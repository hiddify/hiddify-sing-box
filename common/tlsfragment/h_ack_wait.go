package tf

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"
)

// ackWaitLimit is the most a first fragment waits to be acknowledged. The rest then goes out
// without the wait, and the handshake fails or not by its own deadline.
var ackWaitLimit = 10 * time.Second

// sendFragment is writeAndWaitAck; tests replace it.
var sendFragment = writeAndWaitAck

// ackWait ends the wait for the acknowledgement of a fragment when the connection is closed. The
// wait only knew the context of the TLS config, which lives as long as the box, and it holds the
// socket, whose close waits for it. On a path that lets TCP connect and then drops the data, as a
// filter does, the dial timed out and closed the connection, but the close and the dial hung with
// it for as long as the system sends the fragment again, a quarter of an hour, asking the kernel a
// hundred times a second. From Leadaxe/sing-box-lx SPEC 163.
type ackWait struct {
	access sync.Mutex
	closed bool
	cancel context.CancelFunc // of the wait under way
}

func (w *ackWait) run(ctx context.Context, conn *net.TCPConn, payload []byte, fallbackDelay time.Duration) error {
	waitCtx, cancel := context.WithTimeout(ctx, ackWaitLimit)
	defer cancel()
	w.access.Lock()
	if w.closed {
		w.access.Unlock()
		return net.ErrClosed
	}
	w.cancel = cancel
	w.access.Unlock()
	err := sendFragment(waitCtx, conn, payload, fallbackDelay)
	w.access.Lock()
	w.cancel = nil
	closed := w.closed
	w.access.Unlock()
	switch {
	case err == nil:
		return nil
	case closed:
		return net.ErrClosed
	case errors.Is(err, context.DeadlineExceeded) && ctx.Err() == nil:
		return nil // the fragment is written, only the wait is given up
	default:
		return err
	}
}

func (w *ackWait) close() {
	w.access.Lock()
	defer w.access.Unlock()
	w.closed = true
	if w.cancel != nil {
		w.cancel()
	}
}

// Close ends a wait under way first: the socket is closed only after it.
func (c *Conn) Close() error {
	c.ackWait.close()
	return c.Conn.Close()
}
