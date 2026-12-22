package linkspread

import (
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

// Conn is a connection on a link. It tells the pool whether the server answered on it: a filter
// may let a link's TCP handshake through and then drop or reset the connection, while the server
// works over another link.
type Conn struct {
	net.Conn
	pool      *Pool
	link      int
	server    M.Socksaddr
	closeOnce sync.Once
	closeErr  error
	wroteAt   atomic.Int64 // the first write, in Unix nanoseconds
	judged    atomic.Bool  // answered, or already held against the link
	unseen    atomic.Bool  // read around this connection, so nothing is known of the answer
	lost      atomic.Bool  // closed because its link is gone
}

func (c *Conn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if c.judged.Load() {
		return n, err
	}
	if n > 0 {
		if c.judged.CompareAndSwap(false, true) {
			c.pool.reached(c.link, c.server)
		}
	} else if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, os.ErrDeadlineExceeded) {
		c.unanswered()
	}
	return n, err
}

func (c *Conn) Write(b []byte) (int, error) {
	if c.wroteAt.Load() == 0 {
		c.wroteAt.CompareAndSwap(0, c.pool.now().UnixNano())
	}
	return c.Conn.Write(b)
}

func (c *Conn) unanswered() {
	if c.wroteAt.Load() == 0 || c.unseen.Load() || c.lost.Load() {
		return
	}
	if c.judged.CompareAndSwap(false, true) {
		c.pool.failed(c.link, c.server)
	}
}

func (c *Conn) Close() error {
	c.closeOnce.Do(func() {
		wroteAt := c.wroteAt.Load()
		if wroteAt != 0 && c.pool.now().Sub(time.Unix(0, wroteAt)) >= silentAfter {
			c.unanswered()
		}
		c.pool.access.Lock()
		delete(c.pool.conns, c)
		c.pool.releaseLocked(c.link)
		c.pool.access.Unlock()
		c.closeErr = c.Conn.Close()
	})
	return c.closeErr
}

// SyscallConn is for the ones that need the socket, such as a fragment with an urgent byte. They
// may read from it too, unseen.
func (c *Conn) SyscallConn() (syscall.RawConn, error) {
	conn, isSyscallConn := c.Conn.(syscall.Conn)
	if !isSyscallConn {
		return nil, os.ErrInvalid
	}
	c.unseen.Store(true)
	return conn.SyscallConn()
}

func (c *Conn) Upstream() any {
	return c.Conn
}

// ReaderReplaceable: whoever asks reads from the connection below from now on.
func (c *Conn) ReaderReplaceable() bool {
	c.unseen.Store(true)
	return true
}

func (c *Conn) WriterReplaceable() bool {
	return true
}
