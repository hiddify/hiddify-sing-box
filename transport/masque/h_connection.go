package masque

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	E "github.com/sagernet/sing/common/exceptions"
)

// The tunnel has one connection at a time, made by one attempt: a goroutine that connects, again
// after a backoff, until it works. The tunnel's loops wait for the attempt. The lock covers only the
// fields, so a close and a reset (a network change) go through at once: they used to wait for the
// connect, which held the lock through its tries and its backoff. After a network came back the
// tunnel stayed dead for up to a minute, and the reset, which had waited as long, then closed the new
// connection.

// connectAttempt is a connect under way, with its backoff.
type connectAttempt struct {
	ctx    context.Context // ends when the attempt is given up, or with the connection it made
	cancel context.CancelFunc
	done   chan struct{} // closed when the attempt returned
}

// connection returns the connection in use, waiting for one; an error once the tunnel is closed.
func (e *Tunnel) connection() (*connection, error) {
	for {
		e.mtx.Lock()
		if err := e.ctx.Err(); err != nil {
			e.mtx.Unlock()
			return nil, err
		}
		if conn := e.conn; conn != nil {
			e.mtx.Unlock()
			return conn, nil
		}
		attempt := e.attempt
		if attempt == nil {
			ctx, cancel := context.WithCancel(e.ctx)
			attempt = &connectAttempt{ctx: ctx, cancel: cancel, done: make(chan struct{})}
			e.attempt = attempt
			go e.runAttempt(attempt)
		}
		e.mtx.Unlock()
		select {
		case <-attempt.done:
		case <-attempt.ctx.Done(): // given up: the next one starts now, not when it returned
		}
	}
}

func (e *Tunnel) runAttempt(attempt *connectAttempt) {
	defer close(attempt.done)
	e.leaveStalled(attempt.ctx)
	for failures := 1; ; failures++ {
		conn, err := e.connect(attempt.ctx)
		if err == nil {
			conn.cancel = attempt.cancel
			if !e.adopt(attempt, conn) {
				conn.close()
				return
			}
			e.watchStall(attempt.ctx, conn)
			return
		}
		if attempt.ctx.Err() != nil {
			return
		}
		e.logger.ErrorContext(e.ctx, E.Cause(err, "connect MASQUE tunnel"))
		e.lastError.Store(&err)
		timer := time.NewTimer(reconnectBackoff(e.options.ReconnectDelay, failures))
		select {
		case <-attempt.ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// adopt puts conn in use, and reports false when attempt was given up meanwhile.
func (e *Tunnel) adopt(attempt *connectAttempt, conn *connection) bool {
	e.mtx.Lock()
	defer e.mtx.Unlock()
	if e.attempt != attempt || attempt.ctx.Err() != nil {
		return false
	}
	e.attempt = nil
	e.conn = conn
	e.connected.Store(true)
	e.lastError.Store(nil)
	e.logger.InfoContext(e.ctx, "connected to MASQUE server over ", map[bool]string{true: "HTTP/2", false: "HTTP/3"}[conn.http2])
	return true
}

// drop closes conn when it is still the one in use, and reports whether it was.
//
// The tunnel's loops call it at any error of a read or a write, for each one is final: connect-ip-go
// itself skips a packet it cannot use and answers one that is too large with ICMP, and what is left is
// the end of the stream or of its QUIC connection, or a server that sends no valid datagrams. They
// used to wait for CloseError, which the library returns only once a goroutine of its own has noticed
// and logged the end; until then a read gives the same error at once, over and over.
func (e *Tunnel) drop(conn *connection) bool {
	e.mtx.Lock()
	inUse := e.conn == conn
	if inUse {
		e.conn = nil
		e.connected.Store(false)
	}
	e.mtx.Unlock()
	if inUse {
		conn.close()
	}
	return inUse
}

// detach takes the connection in use and the connect under way from the tunnel; the caller ends them.
func (e *Tunnel) detach() (*connection, *connectAttempt) {
	e.mtx.Lock()
	defer e.mtx.Unlock()
	conn, attempt := e.conn, e.attempt
	e.conn, e.attempt, e.stalled = nil, nil, nil
	e.connected.Store(false)
	return conn, attempt
}

// ResetConnection drops the connection in use, or gives up the connect under way with its backoff,
// so that the tunnel connects again at once: after a network change the old path may be gone, and
// what failed before says nothing about the new one. It does not wait, and touches nothing made
// after it was called.
func (e *Tunnel) ResetConnection() {
	conn, attempt := e.detach()
	e.endpointAccess.Lock()
	clear(e.failures)
	e.endpointAccess.Unlock()
	if attempt != nil {
		attempt.cancel()
	}
	if conn != nil {
		go conn.close() // the caller handles a network change, and a close may wait for a dead detour
	}
}

// answerTimeout is how long a server has to answer CONNECT-IP once the QUIC handshake is done.
var answerTimeout = 15 * time.Second

// closeUnanswered closes conn when ctx ends, or after answerTimeout, before the function it returns
// is called; that function then returns why. connect-ip-go sends CONNECT-IP and waits for the
// answer without a context: where a filter lets the handshake through and drops what follows, the
// connect, and a close of the tunnel, waited for QUIC's idle timeout, and for a server that keeps
// the connection alive without an answer, for good.
func closeUnanswered(ctx context.Context, conn *quic.Conn) func() error {
	var timedOut atomic.Bool
	closeConn := func() { _ = conn.CloseWithError(0, "") }
	timer := time.AfterFunc(answerTimeout, func() {
		timedOut.Store(true)
		closeConn()
	})
	stop := context.AfterFunc(ctx, closeConn)
	return func() error {
		stopped := timer.Stop()
		if !stop() {
			return context.Cause(ctx)
		}
		if !stopped || timedOut.Load() {
			return E.New("no answer to CONNECT-IP in ", answerTimeout)
		}
		return nil
	}
}
