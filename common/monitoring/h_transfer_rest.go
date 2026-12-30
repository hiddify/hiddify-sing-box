package monitoring

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"

	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service/pause"
)

// The transfer check shares the line with the user. One outbound after the other, it downloaded without a
// pause until the last was over. On a simulated line of 2 Mbps a check of six took 25 seconds, in which a video
// got half of the line and stopped six times, and that at every check (hiddify-app #3178). And it went on after a
// network change, which had to wait for its end before the outbounds were tested again.
//
// So the next outbound waits rest times as long as the transfers before it kept the line busy, and what the
// apps have in store fills up again in between. Every outbound is asked to move the same amount, so none keeps the line
// busy for longer than the fastest one of the check: what takes one longer is its server, not the line. And one
// that stalled was over with its last byte. All the waits of a check take one interval at most.
//
// The check stops, and records nothing, once what it learns is not wanted: the network changed, the outbounds are to
// be tested again, or it was turned off. So it does when the device falls asleep: with its waits it could keep the
// outbounds loaded and the radio busy for an interval. The next cycle after the wake checks again.

// transferRest is the waits of one check.
type transferRest struct {
	factor  float64
	access  sync.Mutex
	left    time.Duration // what the waits may still take together
	waiting int           // the outbounds not checked yet
	fastest time.Duration // the shortest time in which one moved it all; 0 when none did yet
}

func (m *OutboundMonitoring) newTransferRest(plan *transferPlan, outbounds int) *transferRest {
	return &transferRest{factor: plan.rest, left: m.interval(), waiting: outbounds}
}

// begins notes that one of the outbounds is checked now.
func (r *transferRest) begins() {
	r.access.Lock()
	defer r.access.Unlock()
	r.waiting--
}

// after is how long to wait after the transfers of an outbound: it moved its last byte after busy, and passed says
// whether that was all. 0 after the last outbound.
func (r *transferRest) after(busy time.Duration, passed bool) time.Duration {
	r.access.Lock()
	defer r.access.Unlock()
	if passed && (r.fastest == 0 || busy < r.fastest) {
		r.fastest = busy
	}
	if r.fastest > 0 {
		busy = min(busy, r.fastest)
	}
	if r.waiting <= 0 {
		return 0
	}
	wait := min(time.Duration(r.factor*float64(busy)), r.left/time.Duration(r.waiting))
	r.left -= wait
	return wait
}

func sleepUntilDone(ctx context.Context, wait time.Duration) {
	if wait <= 0 {
		return
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-ctx.Done():
	case <-timer.C:
	}
}

// transferContext is the context of a check, ended by stopTransfers.
func (m *OutboundMonitoring) transferContext() (ctx context.Context, end func()) {
	ctx, cancel := context.WithCancel(m.ctx)
	m.transferStop.Store(&cancel)
	return ctx, func() {
		m.transferStop.CompareAndSwap(&cancel, nil)
		cancel()
	}
}

// transfersFollowPause ends the transfer check that runs when the device falls asleep.
func (m *OutboundMonitoring) transfersFollowPause(scope *adapter.Scope) {
	if m.pause == nil {
		return
	}
	element := m.pause.RegisterCallback(func(event int) {
		if event == pause.EventDevicePaused {
			m.stopTransfers()
		}
	})
	scope.Add(func() error {
		m.pause.UnregisterCallback(element)
		return nil
	})
}

// stopTransfers ends the transfer check that runs, if one does.
func (m *OutboundMonitoring) stopTransfers() {
	if stop := m.transferStop.Load(); stop != nil {
		(*stop)()
	}
}

// runAgain has the running cycle run once more: the outbounds were marked for a new test.
func (m *OutboundMonitoring) runAgain() {
	m.cycleAgain.Store(true)
	m.stopTransfers() // it is made after the new cycle
}

// movingDialer is a dialer that notes when its connections last moved data.
type movingDialer struct {
	N.Dialer
	start time.Time
	last  atomic.Int64 // since start
}

func newMovingDialer(dialer N.Dialer) *movingDialer {
	return &movingDialer{Dialer: dialer, start: time.Now()}
}

func (d *movingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	moved := []N.CountFunc{func(n int64) {
		if n > 0 {
			d.last.Store(int64(time.Since(d.start)))
		}
	}}
	return bufio.NewCounterConn(conn, moved, moved), nil
}

// busy is how long the line was kept busy: until the last byte.
func (d *movingDialer) busy() time.Duration {
	return time.Duration(d.last.Load())
}
