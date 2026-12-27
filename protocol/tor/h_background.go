package tor

import (
	"context"
	"errors"
	"net/textproto"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/cretz/bine/control"
	"github.com/cretz/bine/process"
	"github.com/cretz/bine/tor"
)

const (
	torStartTimeout = time.Minute     // for its control port
	torStopTimeout  = 2 * time.Second // to end by itself, then it is killed
	torStableTime   = time.Minute     // ready this long: the next wait is short again
)

var (
	torRetryDelays = []time.Duration{time.Second, 2 * time.Second, 5 * time.Second, 15 * time.Second, 30 * time.Second, time.Minute}

	errTorStart  = E.New("tor did not open its control port in ", torStartTimeout)
	errTorClosed = E.New("tor outbound closed")
)

// torState is what the running tor offers to the connections and the status, or why there is none.
type torState struct {
	access    sync.Mutex
	client    *socks.Client // once tor listens; it holds the connections until it has a circuit
	connected bool          // to the Tor network
	runs      int           // the tors that ended: what one still says after that is not about the next one
	err       error         // why the last tor ended; nil once the next one listens
	retryAt   time.Time     // when the next one is started; zero with err: never
	starting  bool
	closed    bool
	changed   chan struct{} // closed at each change
	tracker   adapter.StatusTracker
}

func newTorState() *torState {
	return &torState{starting: true, changed: make(chan struct{})}
}

func (s *torState) update(change func()) {
	s.access.Lock()
	defer s.access.Unlock()
	change()
	close(s.changed)
	s.changed = make(chan struct{})
}

func (s *torState) start() {
	s.update(func() { s.starting, s.connected = true, false })
}

func (s *torState) listening(client *socks.Client) {
	s.update(func() { s.client, s.err, s.starting = client, nil, false })
}

// run identifies the running tor for setConnected.
func (s *torState) run() int {
	s.access.Lock()
	defer s.access.Unlock()
	return s.runs
}

// setConnected reports whether that is new. It can come just before listening, or after that run ended.
func (s *torState) setConnected(run int) bool {
	isNew := false
	s.update(func() {
		if s.runs == run {
			isNew, s.connected = !s.connected, true
		}
	})
	return isNew
}

func (s *torState) ended() {
	s.update(func() { s.client, s.connected = nil, false; s.runs++ })
}

func (s *torState) failed(err error, retryAt time.Time) {
	s.update(func() { s.client, s.connected, s.starting, s.err, s.retryAt = nil, false, false, err, retryAt })
}

func (s *torState) close() {
	s.update(func() { s.closed = true })
}

func (t *Outbound) Status() adapter.Status {
	s := t.clientState
	s.access.Lock()
	defer s.access.Unlock()
	if s.err != nil && !s.starting && s.retryAt.IsZero() {
		return adapter.StatusFailed
	}
	return s.tracker.Status(s.connected && s.client != nil)
}

func (t *Outbound) StatusError() error {
	s := t.clientState
	s.access.Lock()
	defer s.access.Unlock()
	return s.err
}

// waitClient gives a connection that comes while tor starts, or is about to, the time of a TCP connect.
func (t *Outbound) waitClient(ctx context.Context) (*socks.Client, error) {
	s := t.clientState
	deadline := time.Now().Add(C.TCPTimeout)
	timer := time.NewTimer(C.TCPTimeout)
	defer timer.Stop()
	for {
		s.access.Lock()
		client, err, changed := s.client, s.err, s.changed
		hopeless := err != nil && !s.starting && (s.retryAt.IsZero() || s.retryAt.After(deadline))
		if s.closed {
			hopeless, err = true, errTorClosed
		}
		s.access.Unlock()
		switch {
		case hopeless:
			return nil, err
		case client != nil:
			return client, nil
		}
		select {
		case <-changed:
		case <-timer.C:
			if err != nil {
				return nil, err
			}
			return nil, E.New("tor is still starting after ", C.TCPTimeout)
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// refusedOption: tor does not know the option (552), or not this value (513), and will not at the next start.
// Its other answers can change, such as a port in use.
func refusedOption(err error) bool {
	var answer *textproto.Error
	return errors.As(err, &answer) && (answer.Code == 552 || answer.Code == 513)
}

// startInBackground runs tor and starts it again when it ends. The other outbounds do not wait for it, and tor
// failing does not end the service.
func (t *Outbound) startInBackground(scope *adapter.Scope) {
	ctx, cancel := context.WithCancel(t.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for failures := 0; ; failures++ {
			t.clientState.start()
			ranFor, err := t.runTor(ctx)
			if ctx.Err() != nil {
				return
			}
			if refusedOption(err) {
				t.clientState.failed(err, time.Time{})
				t.logger.Error(E.Cause(err, "tor refused its configuration"))
				return
			}
			if ranFor >= torStableTime {
				failures = 0
			}
			delay := torRetryDelays[min(failures, len(torRetryDelays)-1)]
			t.clientState.failed(err, time.Now().Add(delay))
			t.logger.Error(E.Cause(err, "tor stopped, starting it again in ", delay))
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return
			}
		}
	}()
	scope.Add(func() error {
		t.clientState.close() // for the connections that wait
		cancel()
		<-done
		return nil
	})
}

// runTor runs one tor until it ends (always an error) or ctx is done, and says how long it listened. No tor is left
// when it returns, so the next one gets the data directory.
func (t *Outbound) runTor(ctx context.Context) (ranFor time.Duration, err error) {
	processCtx, kill := context.WithCancelCause(context.WithoutCancel(ctx))
	defer kill(nil)
	var running *torProcess
	conf := *t.startConf
	conf.ProcessCreator = creatorFunc(func(processCtx context.Context, args ...string) (process.Process, error) {
		running = newTorProcess(processCtx, conf.ExePath, args)
		return running, nil
	})
	defer func() {
		if running != nil && running.portFile != "" {
			_ = os.Remove(running.portFile)
		}
	}()
	startTimer := time.AfterFunc(torStartTimeout, func() { kill(errTorStart) })
	stopKill := context.AfterFunc(ctx, func() { kill(ctx.Err()) })
	defer startTimer.Stop()
	defer stopKill()
	instance, err := tor.Start(processCtx, &conf)
	if err != nil {
		if cause := context.Cause(processCtx); cause != nil {
			err = cause
		}
		kill(nil)
		if running != nil && running.Process != nil {
			<-running.done
		}
		return 0, err
	}
	controlConn := instance.Control
	events := make(chan control.Event, 8)
	go t.recvLoop(events)
	clientEvents := make(chan control.Event, 8)
	go t.watchBootstrap(t.clientState.run(), clientEvents)
	err = controlConn.TakeOwnership() // tor ends with the control connection, also when the service is killed
	if err == nil {
		err = controlConn.AddEventListener(clientEvents, control.EventCodeStatusClient)
	}
	if err == nil {
		err = t.configure(controlConn, events)
	}
	if cause := context.Cause(processCtx); err != nil && cause != nil {
		err = cause
	}
	controlDone := make(chan struct{})
	go func() {
		defer close(controlDone)
		for controlConn.HandleNextEvent() == nil {
		}
	}()
	startTimer.Stop()
	stopKill() // from here on tor may end by itself
	if err == nil {
		listensSince := time.Now()
		select {
		case <-ctx.Done():
		case <-running.done:
			err = E.Cause(running.exitError(), "tor ended")
		case <-controlDone:
			err = E.New("tor closed its control connection")
			select { // it does that first when it ends
			case <-running.done:
				err = E.Cause(running.exitError(), "tor ended")
			case <-time.After(time.Second):
			}
		}
		ranFor = time.Since(listensSince)
	}
	t.clientState.ended()
	stopTimer := time.AfterFunc(torStopTimeout, func() { kill(nil) }) // Close too waits for the answers of a tor that hangs
	defer stopTimer.Stop()
	_ = instance.Close()
	<-running.done
	<-controlDone
	close(events)
	close(clientEvents)
	return ranFor, err
}

// watchBootstrap: tor is ready when it is connected to its network, and is tested then.
func (t *Outbound) watchBootstrap(run int, events <-chan control.Event) {
	for event := range events {
		status, isStatus := event.(*control.StatusEvent)
		if !isStatus || status.Action != "BOOTSTRAP" || status.Arguments["PROGRESS"] != "100" || !t.clientState.setConnected(run) {
			continue
		}
		if monitor := monitoring.Get(t.ctx); monitor != nil {
			_ = monitor.TestNow(t.Tag())
		}
	}
}

type creatorFunc func(ctx context.Context, args ...string) (process.Process, error)

func (f creatorFunc) New(ctx context.Context, args ...string) (process.Process, error) {
	return f(ctx, args...)
}
