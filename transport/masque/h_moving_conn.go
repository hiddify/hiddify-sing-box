package masque

import (
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing/common/pipe"
)

// movingConn is the packet connection of a handed-off QUIC connection. It starts on the detour's
// packet connection and moves to a socket of this line while the QUIC connection above it goes on,
// unaware: same connection, same connection ID, another address, as when a NAT gives a client
// another port.
//
// It is not QUIC's own (active) migration on purpose. WARP's edge sends
// disable_active_migration, and a connection moved to a new connection ID stops carrying data
// there; it does follow an address that changes by itself.
//
//	try(socket)  packets go out through socket; they are read from the detour and from it
//	adopt()      the detour is closed, and the socket carries the connection from then on
//
// Until the move is over, each socket has a goroutine that reads it into packets. The adopted
// socket's ends with the next packet, and ReadFrom then reads the socket itself.
type movingConn struct {
	packets  chan movingPacket
	deadline pipe.Deadline
	closed   chan struct{}
	settled  chan struct{} // closed once ReadFrom can read the adopted socket itself

	access       sync.Mutex
	current      *movingSocket // the one written to
	detour       *movingSocket
	adopted      bool
	isClosed     bool
	readDeadline time.Time
}

type movingPacket struct {
	payload []byte
	source  net.Addr
	err     error
}

// movingSocket is one of the packet connections a movingConn ran on.
type movingSocket struct {
	net.PacketConn
	answered     chan struct{} // closed when the first packet of the QUIC connection came
	answeredOnce sync.Once
	closeOnce    sync.Once
	dropped      chan struct{}
}

func newMovingSocket(conn net.PacketConn) *movingSocket {
	return &movingSocket{PacketConn: conn, answered: make(chan struct{}), dropped: make(chan struct{})}
}

func (s *movingSocket) drop() {
	s.closeOnce.Do(func() {
		close(s.dropped)
		_ = s.PacketConn.Close()
	})
}

func newMovingConn(detour net.PacketConn) *movingConn {
	c := &movingConn{
		packets:  make(chan movingPacket, 64),
		deadline: pipe.MakeDeadline(),
		closed:   make(chan struct{}),
		settled:  make(chan struct{}),
		detour:   newMovingSocket(detour),
	}
	c.current = c.detour
	go c.read(c.detour)
	return c
}

// isShortHeader reports a packet of an established QUIC connection (RFC 9000, section 17.3): not
// an answer to the opener, which goes out of the same socket (STUN, QUIC's version negotiation).
func isShortHeader(packet []byte) bool {
	return len(packet) > 0 && packet[0]&0xc0 == 0x40
}

func (c *movingConn) read(socket *movingSocket) {
	buffer := make([]byte, 65535)
	for {
		n, source, err := socket.ReadFrom(buffer)
		if err != nil {
			if c.fatal(socket) {
				c.push(socket, movingPacket{err: err})
			}
			return
		}
		if !c.push(socket, movingPacket{payload: append([]byte(nil), buffer[:n]...), source: source}) {
			return
		}
		if isShortHeader(buffer[:n]) {
			socket.answeredOnce.Do(func() { close(socket.answered) })
		}
		if c.settle(socket) {
			return
		}
	}
}

func (c *movingConn) push(socket *movingSocket, packet movingPacket) bool {
	select {
	case c.packets <- packet:
		return true
	case <-socket.dropped:
	case <-c.closed:
	}
	return false
}

// fatal reports whether the connection ends when socket fails: not a socket that was let go of,
// nor one that is only tried.
func (c *movingConn) fatal(socket *movingSocket) bool {
	c.access.Lock()
	defer c.access.Unlock()
	return !c.isClosed && socket == c.current && (c.adopted || socket == c.detour)
}

// settle hands socket over to ReadFrom once it is adopted, and reports whether it did.
func (c *movingConn) settle(socket *movingSocket) bool {
	c.access.Lock()
	defer c.access.Unlock()
	if !c.adopted || socket != c.current {
		return false
	}
	_ = socket.SetReadDeadline(c.readDeadline)
	close(c.settled)
	return true
}

// try sends the connection's packets through conn from now on, in place of the socket tried
// before, which is closed. It fails when the connection is closed.
func (c *movingConn) try(conn net.PacketConn) (*movingSocket, error) {
	socket := newMovingSocket(conn)
	c.access.Lock()
	if c.isClosed {
		c.access.Unlock()
		socket.drop()
		return nil, net.ErrClosed
	}
	previous := c.current
	c.current = socket
	c.access.Unlock()
	if previous != c.detour {
		previous.drop()
	}
	go c.read(socket)
	return socket, nil
}

// adopt keeps the socket tried last, and closes the detour.
func (c *movingConn) adopt() {
	c.access.Lock()
	c.adopted = true
	c.access.Unlock()
	c.detour.drop()
}

func (c *movingConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		select {
		case packet := <-c.packets: // what came before the socket was handed over
			return packet.copyTo(p)
		default:
		}
		select {
		case <-c.settled:
			select {
			case packet := <-c.packets: // pushed before settled was closed
				return packet.copyTo(p)
			default:
			}
			return c.socket().ReadFrom(p)
		default:
		}
		select {
		case packet := <-c.packets:
			return packet.copyTo(p)
		case <-c.settled:
		case <-c.closed:
			return 0, nil, net.ErrClosed
		case <-c.deadline.Wait():
			return 0, nil, os.ErrDeadlineExceeded
		}
	}
}

func (packet movingPacket) copyTo(p []byte) (int, net.Addr, error) {
	if packet.err != nil {
		return 0, nil, packet.err
	}
	return copy(p, packet.payload), packet.source, nil
}

func (c *movingConn) socket() *movingSocket {
	c.access.Lock()
	defer c.access.Unlock()
	return c.current
}

// WriteTo loses a packet that a socket under trial cannot send, as the network would: QUIC would
// take the error for the end of the connection, and another socket is tried next.
func (c *movingConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	c.access.Lock()
	socket, trial := c.current, c.current != c.detour && !c.adopted
	c.access.Unlock()
	n, err := socket.WriteTo(p, addr)
	if err != nil && trial {
		return len(p), nil
	}
	return n, err
}

func (c *movingConn) LocalAddr() net.Addr {
	return c.socket().LocalAddr()
}

func (c *movingConn) SetDeadline(t time.Time) error {
	return c.SetReadDeadline(t)
}

func (c *movingConn) SetReadDeadline(t time.Time) error {
	c.deadline.Set(t)
	c.access.Lock()
	defer c.access.Unlock()
	c.readDeadline = t
	select {
	case <-c.settled:
		return c.current.SetReadDeadline(t)
	default:
		return nil // settle sets it on the socket
	}
}

func (c *movingConn) SetWriteDeadline(time.Time) error {
	return nil
}

func (c *movingConn) Close() error {
	c.access.Lock()
	if c.isClosed {
		c.access.Unlock()
		return nil
	}
	c.isClosed = true
	current := c.current
	c.access.Unlock()
	close(c.closed)
	c.detour.drop()
	current.drop()
	return nil
}
