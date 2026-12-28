package tunnel

import (
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/call/common"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

const (
	packetQueueSize = 64
	// maxUDPDestinations is how many destinations one packet connection keeps an id for; the one not
	// sent to for the longest time makes room for a new one.
	maxUDPDestinations = 256
)

type queuedPacket struct {
	payload []byte
	source  M.Socksaddr
}

// packetQueue holds received datagrams, each on its own, until they are read. When it is full new
// ones are dropped, as UDP does.
type packetQueue struct {
	packets    chan queuedPacket
	deadline   pipe.Deadline
	bridgeDone <-chan struct{}
	done       chan struct{}
	once       sync.Once
}

func newPacketQueue(rb *RelayBridge) *packetQueue {
	return &packetQueue{
		packets:    make(chan queuedPacket, packetQueueSize),
		deadline:   pipe.MakeDeadline(),
		bridgeDone: rb.done,
		done:       make(chan struct{}),
	}
}

func (q *packetQueue) push(payload []byte, source M.Socksaddr) {
	if q.closed() || len(q.packets) == cap(q.packets) {
		return
	}
	select {
	case q.packets <- queuedPacket{append([]byte(nil), payload...), source}:
	default:
	}
}

func (q *packetQueue) pop() (queuedPacket, error) {
	select {
	case <-q.deadline.Wait():
		return queuedPacket{}, os.ErrDeadlineExceeded
	default:
	}
	select {
	case packet := <-q.packets:
		return packet, nil
	case <-q.done:
		return queuedPacket{}, io.EOF
	case <-q.bridgeDone:
		return queuedPacket{}, io.EOF
	case <-q.deadline.Wait():
		return queuedPacket{}, os.ErrDeadlineExceeded
	}
}

// close reports whether this call closed it.
func (q *packetQueue) close() (first bool) {
	q.once.Do(func() {
		close(q.done)
		first = true
	})
	return
}

func (q *packetQueue) closed() bool {
	select {
	case <-q.done:
		return true
	default:
		return false
	}
}

// packetConn is a joiner's UDP socket. An id of the tunnel carries the packets of one
// destination, so each destination gets an id. All packets went to the first destination before,
// and every answer seemed to come from it: a call or a game that asks a STUN server and then
// talks to its peer from the same port never reached the peer.
type packetConn struct {
	rb    *RelayBridge
	queue *packetQueue

	access sync.Mutex
	flows  map[M.Socksaddr]*udpFlow
}

type udpFlow struct {
	id          uint32
	conn        *packetConn
	destination M.Socksaddr
	lastSent    time.Time // guarded by conn.access
}

func newPacketConn(rb *RelayBridge) *packetConn {
	return &packetConn{rb: rb, queue: newPacketQueue(rb), flows: make(map[M.Socksaddr]*udpFlow)}
}

func (c *packetConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	packet, err := c.queue.pop()
	if err != nil {
		return M.Socksaddr{}, err
	}
	_, err = buffer.Write(packet.payload)
	return packet.source, err
}

func (c *packetConn) ReadFrom(p []byte) (int, net.Addr, error) {
	packet, err := c.queue.pop()
	if err != nil {
		return 0, nil, err
	}
	n := copy(p, packet.payload)
	if packet.source.IsDomain() {
		return n, packet.source, nil
	}
	return n, packet.source.UDPAddr(), nil
}

func (c *packetConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	return c.write(buffer.Bytes(), destination)
}

func (c *packetConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := c.write(p, M.SocksaddrFromNet(addr)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *packetConn) write(p []byte, destination M.Socksaddr) error {
	destination = destination.Unwrap()
	name := destination.String()
	if destination.IsIPv6() || len(name) > 255 {
		// the tunnel does not carry it; the other destinations of the socket go on
		c.rb.logger.Debug("relay: dropped a UDP packet to ", common.MaskAddr(name))
		return nil
	}
	id, err := c.id(destination)
	if err != nil {
		return err
	}
	payload := make([]byte, 0, 1+len(name)+len(p))
	payload = append(payload, byte(len(name)))
	payload = append(payload, name...)
	c.rb.send(id, MsgUDP, append(payload, p...))
	return nil
}

func (c *packetConn) id(destination M.Socksaddr) (uint32, error) {
	c.access.Lock()
	if c.queue.closed() || c.rb.closed.Load() {
		c.access.Unlock()
		return 0, io.ErrClosedPipe
	}
	flow := c.flows[destination]
	var oldest *udpFlow
	if flow == nil {
		if len(c.flows) >= maxUDPDestinations {
			for _, it := range c.flows {
				if oldest == nil || it.lastSent.Before(oldest.lastSent) {
					oldest = it
				}
			}
			delete(c.flows, oldest.destination)
		}
		flow = &udpFlow{id: c.rb.nextID.Add(1), conn: c, destination: destination}
		c.flows[destination] = flow
		c.rb.udpClients.Store(flow.id, flow)
	}
	flow.lastSent = time.Now()
	c.access.Unlock()
	if oldest != nil {
		oldest.close()
	}
	return flow.id, nil
}

func (f *udpFlow) close() {
	f.conn.rb.udpClients.Delete(f.id)
	f.conn.rb.send(f.id, MsgClose, nil)
}

func (c *packetConn) Close() error {
	c.access.Lock()
	first := c.queue.close()
	flows := c.flows
	c.flows = nil
	c.access.Unlock()
	if first { // else the tunnel closed, and the other side with it
		for _, flow := range flows {
			flow.close()
		}
	}
	return nil
}

func (c *packetConn) LocalAddr() net.Addr           { return tunnelAddr{} }
func (c *packetConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *packetConn) SetReadDeadline(t time.Time) error {
	c.queue.deadline.Set(t)
	return nil
}
func (c *packetConn) SetWriteDeadline(time.Time) error { return nil } // a write does not wait

// creatorUDPConn is one id of a joiner's UDP socket, on the creator's side. It read the datagrams
// that were waiting as one, which no destination understands.
type creatorUDPConn struct {
	id    uint32
	rb    *RelayBridge
	queue *packetQueue
}

func (c *creatorUDPConn) Read(b []byte) (int, error) {
	packet, err := c.queue.pop()
	return copy(b, packet.payload), err
}

func (c *creatorUDPConn) Write(b []byte) (int, error) {
	if c.queue.closed() {
		return 0, io.ErrClosedPipe
	}
	c.rb.send(c.id, MsgUDPReply, b)
	return len(b), nil
}

func (c *creatorUDPConn) Close() error {
	if c.queue.close() {
		c.rb.send(c.id, MsgClose, nil)
		c.rb.udpClients.Delete(c.id)
	}
	return nil
}

func (c *creatorUDPConn) LocalAddr() net.Addr           { return tunnelAddr{} }
func (c *creatorUDPConn) RemoteAddr() net.Addr          { return tunnelAddr{} }
func (c *creatorUDPConn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }
func (c *creatorUDPConn) SetReadDeadline(t time.Time) error {
	c.queue.deadline.Set(t)
	return nil
}
func (c *creatorUDPConn) SetWriteDeadline(time.Time) error { return nil }

var (
	_ N.NetPacketConn = (*packetConn)(nil)
	_ net.Conn        = (*creatorUDPConn)(nil)
)
