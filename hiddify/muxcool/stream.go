package muxcool

import (
	"encoding/binary"
	"io"
	"net"
	"os"
	"sync"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/pipe"
)

type packet struct {
	data   *buf.Buffer
	source M.Socksaddr
}

// stream is one connection in a carrier.
type stream struct {
	carrier     *carrier
	id          uint16
	destination M.Socksaddr
	packet      bool

	requested bool // the New frame is sent; under carrier.writeAccess, written once
	announced chan struct{}

	access       sync.Mutex
	queue        []packet
	queued       int
	err          error         // no more data after the queue
	readable     chan struct{} // cap 1: something to read, or the end
	drained      chan struct{} // cap 1: the reader took something
	done         chan struct{}
	readDeadline pipe.Deadline
}

func newStream(c *carrier, id uint16, destination M.Socksaddr, isPacket bool) *stream {
	return &stream{
		carrier: c, id: id, destination: destination, packet: isPacket,
		announced: make(chan struct{}), readable: make(chan struct{}, 1), drained: make(chan struct{}, 1),
		done: make(chan struct{}), readDeadline: pipe.MakeDeadline(),
	}
}

func signal(channel chan struct{}) {
	select {
	case channel <- struct{}{}:
	default:
	}
}

// deliver queues what came from the server. It waits while the queue is full, which holds back the
// whole carrier, and returns false when the reader took nothing for stallTimeout. Packets are
// dropped instead, as a full socket buffer does.
func (s *stream) deliver(data *buf.Buffer, source M.Socksaddr) bool {
	var timer *time.Timer
	for {
		s.access.Lock()
		if s.err != nil {
			s.access.Unlock()
			data.Release()
			return true
		}
		if s.queued < queueLimit {
			s.queue = append(s.queue, packet{data, source})
			s.queued += data.Len()
			s.access.Unlock()
			signal(s.readable)
			return true
		}
		s.access.Unlock()
		if s.packet {
			data.Release()
			return true
		}
		if timer == nil {
			timer = time.NewTimer(stallTimeout)
			defer timer.Stop()
		} else {
			timer.Reset(stallTimeout)
		}
		select {
		case <-s.drained:
		case <-s.done:
		case <-timer.C:
			data.Release()
			return false
		}
	}
}

// finish ends the stream: what is queued can still be read, then err.
func (s *stream) finish(err error) {
	s.access.Lock()
	defer s.access.Unlock()
	if s.err == nil {
		s.err = err
		close(s.done)
	}
	signal(s.readable)
}

// next calls take with the first packet; take returns whether it is used up.
func (s *stream) next(take func(packet) bool) error {
	for {
		if isClosed(s.readDeadline.Wait()) {
			return os.ErrDeadlineExceeded
		}
		s.access.Lock()
		if len(s.queue) > 0 {
			first := s.queue[0]
			before := first.data.Len()
			if take(first) {
				s.queued -= before
				first.data.Release()
				s.queue[0] = packet{}
				s.queue = s.queue[1:]
				if len(s.queue) == 0 {
					s.queue = nil
				}
			} else {
				s.queued -= before - first.data.Len()
			}
			if len(s.queue) > 0 || s.err != nil {
				signal(s.readable) // for another reader
			}
			s.access.Unlock()
			signal(s.drained)
			return nil
		}
		err := s.err
		s.access.Unlock()
		if err != nil {
			signal(s.readable)
			return err
		}
		select {
		case <-s.readable:
		case <-s.readDeadline.Wait():
			return os.ErrDeadlineExceeded
		}
	}
}

func isClosed(channel <-chan struct{}) bool {
	select {
	case <-channel:
		return true
	default:
		return false
	}
}

// send writes data in one frame, the first one with the address. address is that of a packet.
func (s *stream) send(data []byte, address M.Socksaddr) error {
	const maxHeader = 6 + 1 + M.MaxSocksaddrLength + 2
	frame := buf.NewSize(maxHeader + len(data))
	return s.carrier.writeFrame(frame, func() error {
		select {
		case <-s.done:
			s.access.Lock()
			defer s.access.Unlock()
			if s.err == io.EOF {
				return io.ErrClosedPipe
			}
			return s.err
		default:
		}
		status, network := byte(vmess.StatusKeep), byte(vmess.NetworkTCP)
		if s.packet {
			network = vmess.NetworkUDP
		} else {
			address = s.destination
		}
		var option byte
		if len(data) > 0 {
			option = vmess.OptionData
		}
		if !s.requested {
			status = vmess.StatusNew
			if !address.IsValid() {
				address = s.destination
			}
		}
		if status == vmess.StatusNew || s.packet {
			writeHeader(frame, 0, s.id, status, option)
			frame.WriteByte(network)
			if err := vmess.AddressSerializer.WriteAddrPort(frame, address); err != nil {
				return err
			}
			binary.BigEndian.PutUint16(frame.Bytes(), uint16(frame.Len()-2))
		} else {
			writeHeader(frame, 4, s.id, status, option)
		}
		if len(data) > 0 {
			binary.BigEndian.PutUint16(frame.Extend(2), uint16(len(data)))
			frame.Write(data)
		}
		if !s.requested {
			s.requested = true
			close(s.announced)
			s.carrier.unanswered.CompareAndSwap(0, time.Now().UnixNano())
		}
		return nil
	})
}

func (s *stream) Close() error {
	if s.carrier.remove(s) {
		s.finish(net.ErrClosed)
		select {
		case <-s.announced:
			s.carrier.sendEnd(s.id, false)
		default: // the server never heard of it
			// a first write that is under way sees done; one that passed it has announced it
			go s.endIfAnnounced()
		}
	}
	s.access.Lock()
	for _, it := range s.queue {
		it.data.Release()
	}
	s.queue, s.queued = nil, 0
	s.access.Unlock()
	return nil
}

func (s *stream) endIfAnnounced() {
	s.carrier.writeAccess.Lock()
	requested := s.requested
	s.carrier.writeAccess.Unlock()
	if requested {
		s.carrier.sendEnd(s.id, false)
	}
}

func (s *stream) LocalAddr() net.Addr                { return M.Socksaddr{} }
func (s *stream) RemoteAddr() net.Addr               { return s.destination }
func (s *stream) SetReadDeadline(t time.Time) error  { s.readDeadline.Set(t); return nil }
func (s *stream) SetWriteDeadline(t time.Time) error { return os.ErrInvalid }
func (s *stream) SetDeadline(t time.Time) error      { return s.SetReadDeadline(t) }
func (s *stream) NeedHandshakeForWrite() bool        { return !isClosed(s.announced) }

var _ N.EarlyWriter = (*streamConn)(nil)

// streamConn is a TCP connection. Mux.Cool has no half close: an end is the end of both ways.
type streamConn struct {
	*stream
}

func (c *streamConn) Read(p []byte) (n int, err error) {
	if len(p) == 0 {
		return 0, nil
	}
	err = c.next(func(it packet) bool {
		n, _ = it.data.Read(p)
		return it.data.IsEmpty()
	})
	return
}

func (c *streamConn) Write(p []byte) (n int, err error) {
	if len(p) == 0 {
		if c.NeedHandshakeForWrite() {
			err = c.send(nil, M.Socksaddr{})
		}
		return
	}
	for n < len(p) {
		chunk := p[n:min(len(p), n+maxPayload)]
		if err = c.send(chunk, M.Socksaddr{}); err != nil {
			return
		}
		n += len(chunk)
	}
	return
}

var (
	_ N.PacketConn   = (*PacketConn)(nil)
	_ net.PacketConn = (*PacketConn)(nil)
	_ net.Conn       = (*PacketConn)(nil)
)

// PacketConn is a UDP association.
type PacketConn struct {
	*stream
}

func (c *PacketConn) ReadPacket(buffer *buf.Buffer) (destination M.Socksaddr, err error) {
	var short bool
	err = c.next(func(it packet) bool {
		destination = it.source
		if short = it.data.Len() > buffer.FreeLen(); !short {
			buffer.Write(it.data.Bytes())
		}
		return true
	})
	if err == nil && short {
		err = io.ErrShortBuffer
	}
	return
}

func (c *PacketConn) ReadFrom(p []byte) (n int, addr net.Addr, err error) {
	buffer := buf.With(p)
	destination, err := c.ReadPacket(buffer)
	if err != nil {
		return 0, nil, err
	}
	if destination.IsFqdn() {
		return buffer.Len(), destination, nil
	}
	return buffer.Len(), destination.UDPAddr(), nil
}

func (c *PacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	return c.writePacket(buffer.Bytes(), destination)
}

func (c *PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if err := c.writePacket(p, M.SocksaddrFromNet(addr)); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *PacketConn) writePacket(p []byte, destination M.Socksaddr) error {
	if len(p) > maxPayload {
		return E.New("packet too large for multiplex: ", len(p)) // the server would drop the carrier
	}
	if !destination.IsValid() {
		destination = c.destination
	}
	return c.send(p, destination)
}

func (c *PacketConn) Read(p []byte) (n int, err error) {
	n, _, err = c.ReadFrom(p)
	return
}

func (c *PacketConn) Write(p []byte) (int, error) {
	if err := c.writePacket(p, c.destination); err != nil {
		return 0, err
	}
	return len(p), nil
}
