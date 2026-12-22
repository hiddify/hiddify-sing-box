package soar

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"sync"
	"time"
)

// splitPacketConn is the Soar client's one UDP socket. The client opens it once and stops reading
// for good at the first error, but sing-box closes every outside socket when the network changes
// or all connections are closed (ConnectionManager.CloseAll): the tunnel then stayed dead until
// the next connect. So the sockets behind it are opened again when they fail, and only Close ends
// it.
//
// With the smart pool there are two: datagrams to the pool go through a plain loopback socket, the
// rest through the outbound's protected socket, which may be bound to the outside interface and so
// unable to reach the loopback. Reads come from both. Without a pool there is only the outside one.
type splitPacketConn struct {
	pool    *net.UDPAddr     // nil without a pool
	local   *reopeningSocket // to the pool, nil without one
	outside *reopeningSocket // to the resolvers

	packets   chan packet
	done      chan struct{}
	closeOnce sync.Once

	deadlineMu sync.Mutex
	deadlineCh chan struct{} // replaced on every SetReadDeadline, closed when it passes
}

type packet struct {
	data []byte
	addr net.Addr
}

func newSplitPacketConn(ctx context.Context, pool *net.UDPAddr, listenOutside func(context.Context) (net.PacketConn, error)) (net.PacketConn, error) {
	c := &splitPacketConn{
		pool:       pool,
		packets:    make(chan packet, 64),
		done:       make(chan struct{}),
		deadlineCh: make(chan struct{}),
	}
	var err error
	c.outside, err = newReopeningSocket(func() (net.PacketConn, error) { return listenOutside(ctx) })
	if err != nil {
		return nil, err
	}
	if pool != nil {
		c.local, err = newReopeningSocket(func() (net.PacketConn, error) {
			var lc net.ListenConfig
			return lc.ListenPacket(ctx, "udp", net.JoinHostPort(pool.IP.String(), "0"))
		})
		if err != nil {
			c.outside.close()
			return nil, err
		}
		go c.readLoop(c.local)
	}
	go c.readLoop(c.outside)
	return c, nil
}

func (c *splitPacketConn) readLoop(socket *reopeningSocket) {
	buffer := make([]byte, 65535)
	for {
		conn := socket.wait(c.done)
		if conn == nil {
			return
		}
		n, addr, err := conn.ReadFrom(buffer)
		if err != nil {
			socket.fail(conn)
			continue
		}
		socket.received(conn)
		select {
		case c.packets <- packet{data: bytes.Clone(buffer[:n]), addr: addr}:
		case <-c.done:
			return
		}
	}
}

func (c *splitPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select { // closed is closed, even with a deadline that passed too
	case <-c.done:
		return 0, nil, net.ErrClosed
	default:
	}
	c.deadlineMu.Lock()
	deadlineCh := c.deadlineCh
	c.deadlineMu.Unlock()
	select {
	case pk := <-c.packets:
		return copy(p, pk.data), pk.addr, nil
	case <-deadlineCh:
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.done:
		return 0, nil, net.ErrClosed
	}
}

func (c *splitPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if udpAddr, ok := addr.(*net.UDPAddr); ok && c.pool != nil && udpAddr.IP.Equal(c.pool.IP) && udpAddr.Port == c.pool.Port {
		return c.local.writeTo(p, addr)
	}
	return c.outside.writeTo(p, addr)
}

func (c *splitPacketConn) Close() error {
	c.closeOnce.Do(func() {
		close(c.done)
		if c.local != nil {
			c.local.close()
		}
		c.outside.close()
	})
	return nil
}

func (c *splitPacketConn) LocalAddr() net.Addr {
	return c.outside.localAddr()
}

func (c *splitPacketConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *splitPacketConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	ch := make(chan struct{})
	c.deadlineCh = ch
	if !t.IsZero() {
		if wait := time.Until(t); wait <= 0 {
			close(ch)
		} else {
			time.AfterFunc(wait, func() {
				c.deadlineMu.Lock()
				defer c.deadlineMu.Unlock()
				if c.deadlineCh == ch {
					close(ch)
				}
			})
		}
	}
	return nil
}

// SetWriteDeadline does nothing: a UDP write does not wait for the peer.
func (c *splitPacketConn) SetWriteDeadline(t time.Time) error {
	return nil
}

const (
	reopenBackoffMin = 100 * time.Millisecond
	reopenBackoffMax = 5 * time.Second
	// socketShortLife: a socket that failed sooner than this, without a packet, did not work.
	socketShortLife = time.Second
)

// reopeningSocket is a UDP socket that is opened again after it failed. The next write opens it,
// not a timer, so an idle tunnel on a dead network costs nothing; while opening it keeps failing,
// writes fail without trying for a time that grows to reopenBackoffMax.
type reopeningSocket struct {
	open func() (net.PacketConn, error)

	mu       sync.Mutex
	conn     net.PacketConn // nil after a failure, until the next write
	addr     net.Addr       // of the last open socket
	opened   chan struct{}  // closed while conn is set
	openedAt time.Time
	worked   bool // conn received a packet
	failures int  // in a row
	retryAt  time.Time
	closed   bool
}

func newReopeningSocket(open func() (net.PacketConn, error)) (*reopeningSocket, error) {
	s := &reopeningSocket{open: open, opened: make(chan struct{})}
	if _, err := s.get(); err != nil {
		return nil, err
	}
	return s, nil
}

// get returns the socket, and opens it when there is none.
func (s *reopeningSocket) get() (net.PacketConn, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, net.ErrClosed
	}
	if s.conn != nil {
		return s.conn, nil
	}
	if time.Now().Before(s.retryAt) {
		return nil, errors.New("the UDP socket failed, waiting to open it again")
	}
	conn, err := s.open()
	if err != nil {
		s.backOff()
		return nil, err
	}
	s.conn, s.addr, s.openedAt, s.worked = conn, conn.LocalAddr(), time.Now(), false
	close(s.opened)
	return conn, nil
}

// backOff delays the next open. Call it with mu held.
func (s *reopeningSocket) backOff() {
	s.retryAt = time.Now().Add(min(reopenBackoffMin<<min(s.failures, 10), reopenBackoffMax))
	s.failures++
}

// wait returns the socket once there is one, or nil when done closes first.
func (s *reopeningSocket) wait(done <-chan struct{}) net.PacketConn {
	for {
		s.mu.Lock()
		conn, opened := s.conn, s.opened
		s.mu.Unlock()
		if conn != nil {
			return conn
		}
		select {
		case <-opened:
		case <-done:
			return nil
		}
	}
}

// received notes that conn works.
func (s *reopeningSocket) received(conn net.PacketConn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn == conn {
		s.worked, s.failures = true, 0
	}
}

// fail closes conn after an error, for the next write to open another one.
func (s *reopeningSocket) fail(conn net.PacketConn) {
	_ = conn.Close()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conn != conn {
		return
	}
	s.conn, s.opened = nil, make(chan struct{})
	if s.worked || time.Since(s.openedAt) >= socketShortLife {
		s.failures, s.retryAt = 0, time.Time{}
	} else {
		s.backOff()
	}
}

func (s *reopeningSocket) writeTo(p []byte, addr net.Addr) (int, error) {
	conn, err := s.get()
	if err != nil {
		return 0, err
	}
	n, err := conn.WriteTo(p, addr)
	if !errors.Is(err, net.ErrClosed) {
		return n, err
	}
	// closed under us, and the reader has not noticed yet
	s.fail(conn)
	conn, err = s.get()
	if err != nil {
		return 0, err
	}
	return conn.WriteTo(p, addr)
}

func (s *reopeningSocket) localAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addr
}

func (s *reopeningSocket) close() {
	s.mu.Lock()
	conn := s.conn
	s.conn, s.closed = nil, true
	s.mu.Unlock()
	if conn != nil {
		_ = conn.Close()
	}
}
