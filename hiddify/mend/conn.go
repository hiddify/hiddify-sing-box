package mend

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/pipe"
)

const (
	queueSize   = 2048
	idleMost    = 2 * time.Minute
	sessionMost = 65536
)

type arrived struct {
	packet *buf.Buffer
	from   net.Addr
}

// Channels is how many flows of packets a Conn carries apart from one another between two ends.
const Channels = 2

type channel struct {
	conn         *Conn
	number       byte
	used         atomic.Bool
	queue        chan arrived
	readDeadline pipe.Deadline
}

// Conn is a UDP socket whose packets are mended. Both ends need one, with the same password. Its packets are those of
// Channel(0).
type Conn struct {
	net.PacketConn
	sendKeys, receiveKeys *keys
	order                 time.Duration

	access    sync.RWMutex
	sendings  map[netip.AddrPort]*sending
	receivers map[uint64]*receiving

	channels  [Channels]channel
	readOnce  sync.Once
	readErr   error
	done      chan struct{}
	closeOnce sync.Once
}

// NewConn wraps conn. order is how long packets behind a gap wait for it to be filled, for a protocol that needs them in
// order (TCP in a tunnel); QUIC does not, and packets that come in bursts mislead its measure of the line. 0 waits for none.
func NewConn(conn net.PacketConn, password string, server bool, order time.Duration) (*Conn, error) {
	send, receive, err := newKeys(password, server)
	if err != nil {
		return nil, err
	}
	if socket, ok := conn.(interface {
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	}); ok { // no more is read ahead than the kernel holds
		_ = socket.SetReadBuffer(7 << 20)
		_ = socket.SetWriteBuffer(7 << 20)
	}
	c := &Conn{
		PacketConn: conn, order: order, sendKeys: send, receiveKeys: receive,
		sendings: make(map[netip.AddrPort]*sending), receivers: make(map[uint64]*receiving),
		done: make(chan struct{}),
	}
	for i := range c.channels {
		to := &c.channels[i]
		to.conn, to.number, to.queue, to.readDeadline = c, byte(i), make(chan arrived, queueSize), pipe.MakeDeadline()
	}
	return c, nil
}

// Channel is one of the flows; closing it closes the Conn.
func (c *Conn) Channel(number int) net.PacketConn {
	c.channels[number].used.Store(true)
	return &c.channels[number]
}

func (c *Conn) ReadFrom(p []byte) (int, net.Addr, error)   { return c.Channel(0).ReadFrom(p) }
func (c *Conn) WriteTo(p []byte, to net.Addr) (int, error) { return c.Channel(0).WriteTo(p, to) }
func (c *Conn) SetReadDeadline(t time.Time) error          { return c.Channel(0).SetReadDeadline(t) }
func (c *Conn) SetDeadline(t time.Time) error              { return c.Channel(0).SetDeadline(t) }

func addressOf(addr net.Addr) netip.AddrPort {
	if udp, ok := addr.(*net.UDPAddr); ok {
		address := udp.AddrPort()
		return netip.AddrPortFrom(address.Addr().Unmap(), address.Port())
	}
	return M.SocksaddrFromNet(addr).Unwrap().AddrPort()
}

func (c *Conn) sending(to net.Addr) *sending {
	address := addressOf(to)
	c.access.RLock()
	s := c.sendings[address]
	c.access.RUnlock()
	if s != nil {
		return s
	}
	c.access.Lock()
	defer c.access.Unlock()
	if s = c.sendings[address]; s == nil {
		c.sweep()
		s = newSending(c, to)
		c.sendings[address] = s
	}
	return s
}

// WriteTo sends p, which is mended on the way. A packet that is too large is dropped, as on a path it does not fit: MTU
// discovery then finds the size.
func (c *channel) WriteTo(p []byte, to net.Addr) (int, error) {
	if len(p) > MaxPayload {
		return len(p), nil
	}
	if err := c.conn.sending(to).send(c.number, p); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *Conn) sendFeedback(r *receiving) {
	c.access.RLock()
	s := c.sendings[addressOf(r.from)]
	c.access.RUnlock()
	if s == nil {
		if s = c.sending(r.from); s == nil {
			return
		}
	}
	packet := packets.Get().(*[maxWire]byte)
	defer packets.Put(packet)
	body := packet[headerSize:]
	putUint40(body, r.highest)
	for i, n := range []uint32{r.line.came, r.line.missed, r.lost, r.delivered} {
		binary.BigEndian.PutUint32(body[5+4*i:], n)
	}
	_, _ = c.PacketConn.WriteTo(s.sealer.seal(packet[:headerSize+feedbackSize], kindFeedback, 0), r.from)
}

func (c *Conn) readLoop() {
	defer close(c.done)
	buffer := make([]byte, 65536)
	for {
		n, from, err := c.PacketConn.ReadFrom(buffer)
		if err != nil {
			c.readErr = err
			return
		}
		h, body, err := c.receiveKeys.open(buffer[:n])
		if err != nil {
			continue
		}
		if h.kind == kindFeedback {
			c.access.RLock()
			s := c.sendings[addressOf(from)]
			c.access.RUnlock()
			if s != nil {
				s.feedback(h.sender, h.counter, body)
			}
			// it is one of the peer's packets, which the peer counts as sent
			if r := c.receivers[h.sender]; r != nil {
				r.take(h, nil, from)
			}
			continue
		}
		r := c.receivers[h.sender] // written by this goroutine alone
		if r == nil {
			if len(c.receivers) >= sessionMost {
				continue
			}
			r = newReceiving(c)
			c.access.Lock()
			c.sweep()
			for sender, old := range c.receivers {
				if time.Since(old.touched) > idleMost { // touched is written by this goroutine
					delete(c.receivers, sender)
					old.close()
				}
			}
			c.receivers[h.sender] = r
			c.access.Unlock()
		}
		r.take(h, body, from)
	}
}

// pass gives a packet to the reader of its channel; like a socket, it drops what the reader does not take in time.
func (c *Conn) pass(payload []byte, from net.Addr) {
	if len(payload) == 0 || int(payload[0]) >= Channels {
		return
	}
	to := &c.channels[payload[0]]
	if !to.used.Load() {
		return
	}
	packet := buf.NewSize(len(payload))
	_, _ = packet.Write(payload[1:])
	select {
	case to.queue <- arrived{packet, from}:
	default:
		packet.Release()
	}
}

func (c *channel) ReadFrom(p []byte) (int, net.Addr, error) {
	c.conn.readOnce.Do(func() { go c.conn.readLoop() })
	select {
	case a := <-c.queue:
		n := copy(p, a.packet.Bytes())
		a.packet.Release()
		return n, a.from, nil
	default:
	}
	select {
	case a := <-c.queue:
		n := copy(p, a.packet.Bytes())
		a.packet.Release()
		return n, a.from, nil
	case <-c.readDeadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	case <-c.conn.done:
		return 0, nil, c.conn.readErr
	}
}

func (c *channel) LocalAddr() net.Addr                { return c.conn.PacketConn.LocalAddr() }
func (c *channel) Close() error                       { return c.conn.Close() }
func (c *channel) SetReadDeadline(t time.Time) error  { c.readDeadline.Set(t); return nil }
func (c *channel) SetWriteDeadline(t time.Time) error { return c.conn.PacketConn.SetWriteDeadline(t) }
func (c *channel) SetDeadline(t time.Time) error {
	c.readDeadline.Set(t)
	return c.SetWriteDeadline(t)
}

// sweep forgets the sessions at rest. c.access is held; the receivers are only swept from the goroutine that reads.
func (c *Conn) sweep() {
	now := time.Now()
	for address, s := range c.sendings {
		s.access.Lock()
		idle := !s.last.IsZero() && now.Sub(s.last) > idleMost
		s.access.Unlock()
		if idle {
			delete(c.sendings, address)
			s.close()
		}
	}
}

func (c *Conn) Close() error {
	err := c.PacketConn.Close()
	c.closeOnce.Do(func() {
		c.readOnce.Do(func() { c.readErr = net.ErrClosed; close(c.done) })
		<-c.done
		c.access.Lock()
		defer c.access.Unlock()
		for _, s := range c.sendings {
			s.close()
		}
		for _, r := range c.receivers {
			r.close()
		}
	})
	return err
}
