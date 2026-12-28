package multiplex

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/transport/internal/recvqueue" //H
	"github.com/sagernet/sing-box/transport/sudoku/pool"
)

const (
	frameOpen  byte = 0x01
	frameData  byte = 0x02
	frameClose byte = 0x03
	frameReset byte = 0x04
	framePing  byte = 0x05
	framePong  byte = 0x06
)

const (
	headerSize        = 1 + 4 + 4
	maxFrameSize      = 256 * 1024
	maxDataPayload    = 128 * 1024
	keepaliveInterval = 15 * time.Second

	// Frames of at most coalesceMaxPayload bytes are queued and written together with the
	// frames of other streams; larger ones are written directly behind the queue. A sender
	// that finds coalesceMaxPending bytes queued waits for its turn to write.
	coalesceMaxPayload = 4 * 1024
	coalesceMaxPending = 64 * 1024
)

var errMuxReceiveQueueFull = errors.New("mux receive queue full")

type acceptEvent struct {
	stream  *stream
	payload []byte
}

type Session struct {
	conn net.Conn

	// writeMu is held by whichever goroutine is writing to conn. Small frames wait in
	// pending (guarded by pendMu) so that one write can carry the frames of several streams.
	writeMu sync.Mutex
	pendMu  sync.Mutex
	pending *bytes.Buffer

	streamsMu sync.Mutex
	streams   map[uint32]*stream
	received  *recvqueue.Group //H: what the streams did not read yet
	nextID    uint32

	acceptCh chan acceptEvent

	closed    chan struct{}
	closeOnce sync.Once
	closeErr  error

	// wroteSinceTick is set by sendFrame and consumed by the idle keepalive tick.
	wroteSinceTick atomic.Bool
	keepaliveOnce  sync.Once
	pongPending    atomic.Bool
}

func NewClientSession(conn net.Conn) (*Session, error) {
	if conn == nil {
		return nil, fmt.Errorf("nil conn")
	}
	s := &Session{
		conn:     conn,
		streams:  make(map[uint32]*stream),
		received: recvqueue.NewGroup(), //H
		closed:   make(chan struct{}),
	}
	go s.readLoop()
	s.startKeepalive(keepaliveInterval)
	return s, nil
}

func NewServerSession(conn net.Conn) (*Session, error) {
	if conn == nil {
		return nil, fmt.Errorf("nil conn")
	}
	s := &Session{
		conn:     conn,
		streams:  make(map[uint32]*stream),
		received: recvqueue.NewGroup(), //H
		acceptCh: make(chan acceptEvent, 256),
		closed:   make(chan struct{}),
	}
	go s.readLoop()
	s.startKeepalive(keepaliveInterval)
	return s, nil
}

func (s *Session) IsClosed() bool {
	if s == nil {
		return true
	}
	select {
	case <-s.closed:
		return true
	default:
		return false
	}
}

func (s *Session) Done() <-chan struct{} {
	if s == nil {
		ch := make(chan struct{})
		close(ch)
		return ch
	}
	return s.closed
}

func (s *Session) closedErr() error {
	s.streamsMu.Lock()
	err := s.closeErr
	s.streamsMu.Unlock()
	if err == nil {
		return io.ErrClosedPipe
	}
	return err
}

func (s *Session) closeWithError(err error) {
	if err == nil {
		err = io.ErrClosedPipe
	}
	s.closeOnce.Do(func() {
		s.streamsMu.Lock()
		if s.closeErr == nil {
			s.closeErr = err
		}
		streams := make([]*stream, 0, len(s.streams))
		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.streams = make(map[uint32]*stream)
		s.streamsMu.Unlock()

		for _, st := range streams {
			st.closeNoSend(err)
		}

		close(s.closed)
		_ = s.conn.Close()

		s.pendMu.Lock()
		if s.pending != nil {
			pool.PutBuffer(s.pending)
			s.pending = nil
		}
		s.pendMu.Unlock()
	})
}

func (s *Session) Close() error {
	if s == nil {
		return nil
	}
	s.closeWithError(io.ErrClosedPipe)
	return nil
}

func (s *Session) registerStream(st *stream) {
	s.streamsMu.Lock()
	s.streams[st.id] = st
	s.streamsMu.Unlock()
}

func (s *Session) getStream(id uint32) *stream {
	s.streamsMu.Lock()
	st := s.streams[id]
	s.streamsMu.Unlock()
	return st
}

func (s *Session) removeStream(id uint32) {
	s.streamsMu.Lock()
	delete(s.streams, id)
	s.streamsMu.Unlock()
}

func (s *Session) nextStreamID() uint32 {
	s.streamsMu.Lock()
	s.nextID++
	id := s.nextID
	if id == 0 {
		s.nextID++
		id = s.nextID
	}
	s.streamsMu.Unlock()
	return id
}

func (s *Session) sendFrame(frameType byte, streamID uint32, payload []byte) error {
	if s.IsClosed() {
		return s.closedErr()
	}
	if len(payload) > maxFrameSize {
		return fmt.Errorf("mux payload too large: %d", len(payload))
	}

	var err error
	if len(payload) <= coalesceMaxPayload {
		err = s.sendQueued(frameType, streamID, payload)
	} else {
		err = s.sendDirect(frameType, streamID, payload)
	}
	if err != nil {
		return err
	}
	// Load first: the store only happens once per keepalive interval, so the hot path
	// never writes the shared cache line.
	if !s.wroteSinceTick.Load() {
		s.wroteSinceTick.Store(true)
	}
	return nil
}

func putHeader(header []byte, frameType byte, streamID uint32, payloadLen int) {
	header[0] = frameType
	binary.BigEndian.PutUint32(header[1:5], streamID)
	binary.BigEndian.PutUint32(header[5:9], uint32(payloadLen))
}

// sendQueued appends the frame to the pending batch, then writes the batch unless another
// goroutine is already writing, which picks the frame up when it finishes its current write.
func (s *Session) sendQueued(frameType byte, streamID uint32, payload []byte) error {
	var header [headerSize]byte
	putHeader(header[:], frameType, streamID, len(payload))

	s.pendMu.Lock()
	if s.pending == nil {
		s.pending = pool.GetBuffer()
	}
	s.pending.Write(header[:])
	s.pending.Write(payload)
	full := s.pending.Len() >= coalesceMaxPending
	s.pendMu.Unlock()
	return s.flushPending(full)
}

// flushPending writes the pending batch. Unless wait is set it gives up when another
// goroutine holds the write role; that goroutine rechecks the batch after each write, so
// no frame is stranded.
func (s *Session) flushPending(wait bool) error {
	for {
		if wait {
			s.writeMu.Lock()
		} else if !s.writeMu.TryLock() {
			return nil
		}
		err := s.writeBatch(nil)
		s.writeMu.Unlock()
		if err != nil {
			return err
		}
		wait = false

		s.pendMu.Lock()
		empty := s.pending == nil
		s.pendMu.Unlock()
		if empty {
			return nil
		}
	}
}

// writeBatch writes the pending batch, followed by header when it is not nil, with one
// write. writeMu must be held.
func (s *Session) writeBatch(header []byte) error {
	s.pendMu.Lock()
	batch := s.pending
	s.pending = nil
	s.pendMu.Unlock()

	var err error
	switch {
	case batch == nil && header == nil:
		return nil
	case batch == nil:
		_, err = s.conn.Write(header)
	default:
		batch.Write(header)
		_, err = s.conn.Write(batch.Bytes())
		pool.PutBuffer(batch)
	}
	if err != nil {
		s.closeWithError(err)
	}
	return err
}

// sendDirect writes a large frame behind any batch that is already pending, which keeps the
// frames of a stream in order. The header travels with the batch; nothing can be queued in
// front of the payload because writeMu is held until it is written.
func (s *Session) sendDirect(frameType byte, streamID uint32, payload []byte) error {
	var header [headerSize]byte
	putHeader(header[:], frameType, streamID, len(payload))

	s.writeMu.Lock()
	err := s.writeBatch(header[:])
	if err == nil {
		if _, err = s.conn.Write(payload); err != nil {
			s.closeWithError(err)
		}
	}
	s.writeMu.Unlock()
	if err != nil {
		return err
	}
	// Frames queued while this one was being written still need a writer.
	_ = s.flushPending(false)
	return nil
}

// requestPong answers a ping off the read loop, which must not block on a write. Pings that
// arrive while a pong is still waiting to be sent share it.
func (s *Session) requestPong() {
	if s.pongPending.Swap(true) {
		return
	}
	go func() {
		s.pongPending.Store(false)
		_ = s.sendFrame(framePong, 0, nil)
	}()
}

func (s *Session) startKeepalive(interval time.Duration) {
	if s == nil || interval <= 0 {
		return
	}
	s.keepaliveOnce.Do(func() {
		go func() {
			ticker := time.NewTicker(interval)
			defer ticker.Stop()
			for {
				select {
				case <-ticker.C:
					if s.wroteSinceTick.Swap(false) {
						continue
					}
					// Stream zero is never allocated. v0.4.7 peers ignore DATA
					// frames for unknown streams, so this remains compatible.
					if err := s.sendFrame(frameData, 0, nil); err != nil {
						return
					}
					// The keepalive itself is not traffic.
					s.wroteSinceTick.Store(false)
				case <-s.closed:
					return
				}
			}
		}()
	})
}

func (s *Session) sendReset(streamID uint32, msg string) {
	if msg == "" {
		msg = "reset"
	}
	_ = s.sendFrame(frameReset, streamID, []byte(msg))
	_ = s.sendFrame(frameClose, streamID, nil)
}

func (s *Session) OpenStream(openPayload []byte) (net.Conn, error) {
	if s == nil {
		return nil, fmt.Errorf("nil session")
	}
	if s.IsClosed() {
		return nil, s.closedErr()
	}

	streamID := s.nextStreamID()
	st := newStream(s, streamID)
	s.registerStream(st)

	if err := s.sendFrame(frameOpen, streamID, openPayload); err != nil {
		st.closeNoSend(err)
		s.removeStream(streamID)
		return nil, fmt.Errorf("mux open failed: %w", err)
	}
	return st, nil
}

func (s *Session) AcceptStream() (net.Conn, []byte, error) {
	if s == nil {
		return nil, nil, fmt.Errorf("nil session")
	}
	if s.acceptCh == nil {
		return nil, nil, fmt.Errorf("accept is not supported on client sessions")
	}
	select {
	case ev := <-s.acceptCh:
		return ev.stream, ev.payload, nil
	case <-s.closed:
		return nil, nil, s.closedErr()
	}
}

func (s *Session) readLoop() {
	var header [headerSize]byte
	for {
		if _, err := io.ReadFull(s.conn, header[:]); err != nil {
			s.closeWithError(err)
			return
		}
		frameType := header[0]
		streamID := binary.BigEndian.Uint32(header[1:5])
		n := int(binary.BigEndian.Uint32(header[5:9]))
		if n < 0 || n > maxFrameSize {
			s.closeWithError(fmt.Errorf("invalid mux frame length: %d", n))
			return
		}

		var payload []byte
		if n > 0 {
			payload = make([]byte, n)
			if _, err := io.ReadFull(s.conn, payload); err != nil {
				s.closeWithError(err)
				return
			}
		}
		switch frameType {
		case framePing:
			if streamID != 0 || len(payload) != 0 {
				s.closeWithError(errors.New("invalid mux ping frame"))
				return
			}
			s.requestPong()

		case framePong:
			if streamID != 0 || len(payload) != 0 {
				s.closeWithError(errors.New("invalid mux pong frame"))
				return
			}

		case frameOpen:
			if s.acceptCh == nil {
				s.sendReset(streamID, "unexpected open")
				continue
			}
			if streamID == 0 {
				s.sendReset(streamID, "invalid stream id")
				continue
			}
			if existing := s.getStream(streamID); existing != nil {
				s.sendReset(streamID, "stream already exists")
				continue
			}
			st := newStream(s, streamID)
			s.registerStream(st)
			go func() {
				select {
				case s.acceptCh <- acceptEvent{stream: st, payload: payload}:
				case <-s.closed:
					st.closeNoSend(io.ErrClosedPipe)
					s.removeStream(streamID)
				}
			}()

		case frameData:
			st := s.getStream(streamID)
			if st == nil {
				continue
			}
			if len(payload) == 0 {
				continue
			}
			// It waits while the stream's reader is behind, which holds back the peer, and resets the //H
			// stream if the reader stalled: the other streams wait too. //H
			st.received.Push(payload, true) //H

		case frameClose:
			st := s.getStream(streamID)
			if st == nil {
				continue
			}
			if st.closeRemoteWrite() {
				s.removeStream(streamID)
			}

		case frameReset:
			st := s.getStream(streamID)
			if st == nil {
				continue
			}
			msg := trimASCII(payload)
			if msg == "" {
				msg = "reset"
			}
			st.closeNoSend(errors.New(msg))
			s.removeStream(streamID)

		default:
			s.closeWithError(fmt.Errorf("unknown mux frame type: %d", frameType))
			return
		}
	}
}

func trimASCII(b []byte) string {
	i := 0
	j := len(b)
	for i < j {
		c := b[i]
		if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			break
		}
		i++
	}
	for j > i {
		c := b[j-1]
		if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			break
		}
		j--
	}
	if i >= j {
		return ""
	}
	out := make([]byte, j-i)
	copy(out, b[i:j])
	return string(out)
}

type stream struct {
	session *Session
	id      uint32

	writeMu sync.Mutex

	received *recvqueue.Queue //H

	mu                sync.Mutex
	closed            bool
	localReadClosed   bool
	localWriteClosed  bool
	remoteWriteClosed bool
	closeErr          error
}

// streamAddr is the placeholder address every stream reports; streams have no network
// address of their own, and sharing one value saves two allocations per stream.
var streamAddr net.Addr = &net.TCPAddr{}

func newStream(session *Session, id uint32) *stream {
	st := &stream{session: session, id: id}
	st.received = session.received.NewQueue(func() { //H
		st.closeNoSend(errMuxReceiveQueueFull)                //H
		session.removeStream(id)                              //H
		session.sendReset(id, errMuxReceiveQueueFull.Error()) //H
	}) //H
	return st
}

func (c *stream) closeNoSend(err error) {
	if err == nil {
		err = io.EOF
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	if c.closeErr == nil {
		c.closeErr = err
	}
	c.mu.Unlock()
	c.received.End(err) //H
}

func (c *stream) closeRemoteWrite() bool {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return false
	}
	c.remoteWriteClosed = true
	remove := c.localWriteClosed
	c.mu.Unlock()
	c.received.End(io.EOF) //H
	return remove
}

func (c *stream) closedErr() error {
	c.mu.Lock()
	err := c.closedErrLocked()
	c.mu.Unlock()
	return err
}

func (c *stream) closedErrLocked() error {
	if c.closeErr == nil {
		return io.ErrClosedPipe
	}
	return c.closeErr
}

func (c *stream) Read(p []byte) (int, error) {
	return c.received.Read(p) //H
}

func (c *stream) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.session == nil {
		return 0, io.ErrClosedPipe
	}
	if c.session.IsClosed() {
		return 0, c.session.closedErr()
	}

	c.mu.Lock()
	closed := c.closed
	writeClosed := c.localWriteClosed
	c.mu.Unlock()
	if closed {
		return 0, c.closedErr()
	}
	if writeClosed {
		return 0, io.ErrClosedPipe
	}

	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > maxDataPayload {
			chunk = p[:maxDataPayload]
		}
		if err := c.session.sendFrame(frameData, c.id, chunk); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}

func (c *stream) Close() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	sendClose := !c.localWriteClosed
	c.closed = true
	c.localReadClosed = true
	c.localWriteClosed = true
	if c.closeErr == nil {
		c.closeErr = io.ErrClosedPipe
	}
	c.mu.Unlock()
	c.received.Drop(io.ErrClosedPipe) //H

	if c.session != nil {
		if sendClose {
			_ = c.session.sendFrame(frameClose, c.id, nil)
		}
		c.session.removeStream(c.id)
	}
	return nil
}

func (c *stream) CloseWrite() error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.mu.Lock()
	if c.closed || c.localWriteClosed {
		c.mu.Unlock()
		return nil
	}
	c.localWriteClosed = true
	remove := c.remoteWriteClosed || c.localReadClosed
	c.mu.Unlock()

	if c.session == nil {
		return nil
	}
	err := c.session.sendFrame(frameClose, c.id, nil)
	if remove {
		c.session.removeStream(c.id)
	}
	return err
}

func (c *stream) CloseRead() error {
	c.mu.Lock()
	if c.closed || c.localReadClosed {
		c.mu.Unlock()
		return nil
	}
	c.localReadClosed = true
	remove := c.localWriteClosed
	c.mu.Unlock()
	c.received.Drop(io.ErrClosedPipe) //H

	if remove && c.session != nil {
		c.session.removeStream(c.id)
	}
	return nil
}

func (c *stream) LocalAddr() net.Addr  { return streamAddr }
func (c *stream) RemoteAddr() net.Addr { return streamAddr }

func (c *stream) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}
func (c *stream) SetReadDeadline(t time.Time) error { return c.received.SetReadDeadline(t) } //H

// SetWriteDeadline has no effect: the streams share the connection, and a frame cannot be cut short. //H
func (c *stream) SetWriteDeadline(time.Time) error { return nil }
