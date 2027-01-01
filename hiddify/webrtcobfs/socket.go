package webrtcobfs

import (
	"net"
	"sync"
	"syscall"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Each packet inside is two or three of a call. With a system call for each of them those took most of the
// processor time, so many go in one where the system can do that.

const (
	batchSize = 64
	// queueMost is how many packets wait for the socket; then the sender waits too, as with a write of its own.
	queueMost = 128
)

// sender writes to the socket. What comes while it writes goes out together with the next write.
type sender struct {
	conn  net.PacketConn
	batch N.PacketBatchWriter // nil when the system or the connection has none

	access  sync.Mutex
	room    sync.Cond
	buffers []*buf.Buffer
	to      []M.Socksaddr
	writing bool
	closed  bool
	err     error // of a write, for the next caller
}

func newSender(conn net.PacketConn) *sender {
	s := &sender{conn: conn}
	s.room.L = &s.access
	if _, isSocket := conn.(syscall.Conn); isSocket { // not one with a mask around it
		s.batch, _ = bufio.CreatePacketBatchWriter(bufio.NewPacketConn(conn))
	}
	return s
}

// send sends packets, which it releases.
func (s *sender) send(packets []*buf.Buffer, addr net.Addr) error {
	to := M.SocksaddrFromNet(addr)
	if s.batch == nil || !to.IsIP() {
		defer buf.ReleaseMulti(packets)
		for _, packet := range packets {
			if _, err := s.conn.WriteTo(packet.Bytes(), addr); err != nil {
				return err
			}
		}
		return nil
	}
	s.access.Lock()
	defer s.access.Unlock()
	for len(s.buffers) >= queueMost && !s.closed {
		s.room.Wait()
	}
	if s.closed {
		buf.ReleaseMulti(packets)
		return net.ErrClosed
	}
	for _, packet := range packets {
		s.buffers, s.to = append(s.buffers, packet), append(s.to, to)
	}
	if !s.writing {
		s.writing = true
		go s.write()
	}
	err := s.err
	s.err = nil
	return err
}

// write ends when nothing is left to send.
func (s *sender) write() {
	var buffers []*buf.Buffer
	var to []M.Socksaddr
	for {
		s.access.Lock()
		buffers, s.buffers = s.buffers, buffers[:0]
		to, s.to = s.to, to[:0]
		if len(buffers) == 0 {
			s.writing = false
			s.access.Unlock()
			return
		}
		s.room.Broadcast()
		s.access.Unlock()
		if err := s.batch.WritePacketBatch(buffers, to); err != nil {
			s.access.Lock()
			s.err = err
			s.access.Unlock()
		}
		clear(buffers)
	}
}

func (s *sender) close() {
	s.access.Lock()
	defer s.access.Unlock()
	s.closed = true
	s.room.Broadcast()
}

// receiver reads from the socket, for one caller at a time.
type receiver struct {
	conn    net.PacketConn
	batch   N.PacketBatchReadWaiter // nil when the system or the connection has none
	buffers []*buf.Buffer
	from    []M.Socksaddr
	last    *buf.Buffer
	single  []byte
}

func newReceiver(conn net.PacketConn) *receiver {
	r := &receiver{conn: conn}
	if _, isSocket := conn.(syscall.Conn); isSocket {
		r.batch, _ = bufio.CreatePacketBatchReadWaiter(bufio.NewPacketConn(conn))
	}
	if r.batch != nil {
		r.batch.InitializeReadWaiter(N.ReadWaitOptions{MTU: packetSize, BatchSize: batchSize})
	} else {
		r.single = make([]byte, packetSize)
	}
	return r
}

// next gives a packet, which is valid until the next call.
func (r *receiver) next() (packet []byte, from M.Socksaddr, err error) {
	if r.batch == nil {
		n, addr, err := r.conn.ReadFrom(r.single)
		return r.single[:max(n, 0)], M.SocksaddrFromNet(addr).Unwrap(), err
	}
	if r.last != nil {
		r.last.Release()
		r.last = nil
	}
	for len(r.buffers) == 0 {
		if r.buffers, r.from, err = r.batch.WaitReadPackets(); err != nil {
			return nil, M.Socksaddr{}, err
		}
	}
	r.last, from = r.buffers[0], r.from[0].Unwrap()
	r.buffers[0] = nil
	r.buffers, r.from = r.buffers[1:], r.from[1:]
	return r.last.Bytes(), from, nil
}
