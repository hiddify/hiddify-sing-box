package route

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/bufio"
	N "github.com/sagernet/sing/common/network"
)

// A TCP connection ends one direction at a time: an app that sent its request may end its side and
// still wait for the answer. The other direction was then waited for without a limit, and a peer that
// is alive but never ends its side (a server that forgot the connection, an app that never closes the
// socket) kept both sockets, the goroutine of the copy and its buffers for as long as the core ran.
//
// Once one direction has ended, the connection is closed when no byte has passed in the other for
// hHalfCloseIdleTimeout. A byte starts the count again, so a long download after a half-close goes on.
// Until then a connection pays one atomic load for each chunk copied. A connection that the go stack
// of the TUN carries by itself has the same limit there (tun.SpliceHalfCloseIdleTimeout).
//
// From Leadaxe/sing-box-lx.

// hHalfCloseIdleTimeout is a variable for the tests only.
var hHalfCloseIdleTimeout = 2 * time.Minute

// hRelay is a ConnRelay with the limit above. The copies must use remote, not the connection it was
// made with: it counts what passes, and the copies reach the connection under it all the same.
type hRelay struct {
	*bufio.ConnRelay
	app     net.Conn
	remote  net.Conn
	manager *ConnectionManager

	armed      atomic.Bool
	lastActive atomic.Int64 // since armedAt, which is set before armed

	access  sync.Mutex
	over    bool // both directions ended, or the connection was closed
	timer   *time.Timer
	armedAt time.Time
	timeout time.Duration
}

func (m *ConnectionManager) hNewRelay(conn net.Conn, remote net.Conn, onClose N.CloseHandlerFunc) *hRelay {
	relay := &hRelay{manager: m, app: conn}
	counters := []N.CountFunc{relay.touch}
	relay.remote = bufio.NewCounterConn(remote, counters, counters)
	relay.ConnRelay = bufio.NewConnRelay(conn, remote, func(err error) {
		relay.stop()
		if onClose != nil {
			onClose(err)
		}
	})
	return relay
}

func (r *hRelay) touch(int64) {
	if r.armed.Load() {
		r.lastActive.Store(int64(time.Since(r.armedAt)))
	}
}

// arm starts the count when the direction download (else the upload) ended and the other goes on.
func (r *hRelay) arm(ctx context.Context, download bool) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.over || r.timer != nil || hHalfCloseIdleTimeout <= 0 {
		return
	}
	r.timeout = hHalfCloseIdleTimeout
	r.armedAt = time.Now()
	r.armed.Store(true)
	r.timer = time.AfterFunc(r.timeout, func() { r.expire(ctx, download) })
}

func (r *hRelay) expire(ctx context.Context, download bool) {
	r.access.Lock()
	if r.over {
		r.access.Unlock()
		return
	}
	if left := time.Duration(r.lastActive.Load()) + r.timeout - time.Since(r.armedAt); left > 0 {
		r.timer.Reset(left)
		r.access.Unlock()
		return
	}
	r.over = true
	r.access.Unlock()
	if download {
		r.manager.logger.DebugContext(ctx, "connection download finished, upload idle for ", r.timeout, ": closing")
	} else {
		r.manager.logger.DebugContext(ctx, "connection upload finished, download idle for ", r.timeout, ": closing")
		hResetOnClose(r.app) // the answer did not end: the app must not take what it has for all of it
	}
	r.Close(nil)
}

func (r *hRelay) stop() {
	r.access.Lock()
	defer r.access.Unlock()
	r.over = true
	if r.timer != nil {
		r.timer.Stop()
	}
}
