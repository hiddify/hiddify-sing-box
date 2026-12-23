package muxcool

import (
	"bufio"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

// carrier is one VLESS connection and the connections in it.
type carrier struct {
	conn        net.Conn
	writeAccess sync.Mutex // one frame at a time

	access  sync.Mutex
	streams map[uint16]*stream
	lastID  uint16
	err     error // why it closed
	timer   *time.Timer
	onClose func()

	// when a connection was asked for with nothing read since, in Unix nanoseconds; 0: none
	unanswered atomic.Int64
}

func newCarrier(conn net.Conn) *carrier {
	return &carrier{conn: conn, streams: make(map[uint16]*stream)}
}

func (c *carrier) start(onClose func()) {
	c.access.Lock()
	closed := c.err != nil
	c.onClose = onClose
	c.access.Unlock()
	if closed {
		onClose()
		return
	}
	go func() {
		c.close(c.readLoop())
	}()
}

// silent reports whether the server left a connection unanswered for answerTimeout. A storage keeps
// taking what is written to it after the server that read it is gone, so no write ever fails.
func (c *carrier) silent() bool {
	since := c.unanswered.Load()
	return since != 0 && time.Since(time.Unix(0, since)) > answerTimeout
}

// open returns nil when the carrier is closed or full, or its server is silent.
func (c *carrier) open(destination M.Socksaddr, packet bool) *stream {
	c.access.Lock()
	defer c.access.Unlock()
	if c.err != nil || len(c.streams) >= maxStreams || c.lastID == maxIDs || c.silent() {
		return nil
	}
	c.lastID++ // from 1: 0 is XUDP's
	s := newStream(c, c.lastID, destination, packet)
	c.streams[s.id] = s
	if c.timer != nil {
		c.timer.Stop()
	}
	return s
}

// closeIdle closes a carrier with nothing in it.
func (c *carrier) closeIdle() {
	c.closeWhen(net.ErrClosed, true)
}

// remove forgets a stream, and reports whether it was still there.
func (c *carrier) remove(s *stream) bool {
	c.access.Lock()
	defer c.access.Unlock()
	if c.streams[s.id] != s {
		return false
	}
	delete(c.streams, s.id)
	if len(c.streams) == 0 && c.err == nil {
		c.timer = time.AfterFunc(idleTimeout, c.closeIdle)
	}
	return true
}

func (c *carrier) close(err error) {
	c.closeWhen(err, false)
}

func (c *carrier) closeWhen(err error, idle bool) {
	c.access.Lock()
	if c.err != nil || idle && len(c.streams) > 0 {
		c.access.Unlock()
		return
	}
	c.err = err
	streams := c.streams
	c.streams = nil
	onClose := c.onClose
	if c.timer != nil {
		c.timer.Stop()
	}
	c.access.Unlock()
	c.conn.Close()
	for _, s := range streams {
		s.finish(err)
	}
	if onClose != nil {
		onClose()
	}
}

// writeFrame sends one frame. A failed or partial write leaves the stream of frames unusable, so
// it ends the carrier. check runs with the write lock held and may refuse the frame.
func (c *carrier) writeFrame(frame *buf.Buffer, check func() error) error {
	defer frame.Release()
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	if check != nil {
		if err := check(); err != nil {
			return err
		}
	}
	_, err := c.conn.Write(frame.Bytes())
	if err != nil {
		go c.close(E.Cause(err, "multiplex connection"))
	}
	return err
}

// sendEnd tells the server that a connection is over. It must not wait in the caller, which is
// closing a connection: another connection may be writing.
func (c *carrier) sendEnd(id uint16, failed bool) {
	frame := buf.NewSize(6)
	var option byte
	if failed {
		option = vmess.OptionError
	}
	writeHeader(frame, 4, id, vmess.StatusEnd, option)
	go c.writeFrame(frame, nil)
}

func writeHeader(frame *buf.Buffer, metaLen int, id uint16, status byte, option byte) {
	header := frame.Extend(6)
	binary.BigEndian.PutUint16(header, uint16(metaLen))
	binary.BigEndian.PutUint16(header[2:], id)
	header[4], header[5] = status, option
}

func (c *carrier) readLoop() error {
	reader := bufio.NewReaderSize(c.conn, 4096)
	for {
		if err := c.readFrame(reader); err != nil {
			return E.Cause(err, "multiplex connection")
		}
	}
}

func (c *carrier) readFrame(reader *bufio.Reader) error {
	var header [6]byte
	if _, err := io.ReadFull(reader, header[:]); err != nil {
		return err
	}
	c.unanswered.Store(0)
	metaLen := int(binary.BigEndian.Uint16(header[:]))
	id, status, option := binary.BigEndian.Uint16(header[2:]), header[4], header[5]
	if metaLen < 4 || metaLen > 512 {
		return E.New("invalid frame length: ", metaLen)
	}
	var source M.Socksaddr
	if metaLen > 4 {
		meta := buf.NewSize(metaLen - 4)
		_, err := meta.ReadFullFrom(reader, metaLen-4)
		if err == nil && status == vmess.StatusKeep && meta.Byte(0) == vmess.NetworkUDP {
			meta.Advance(1)
			source, err = vmess.AddressSerializer.ReadAddrPort(meta)
		}
		meta.Release()
		if err != nil {
			return err
		}
	}
	c.access.Lock()
	s := c.streams[id]
	c.access.Unlock()
	switch status {
	case vmess.StatusKeep:
	case vmess.StatusEnd:
		if s != nil && c.remove(s) {
			err := io.EOF
			if option&vmess.OptionError != 0 {
				err = E.New("multiplex: the server ended the connection with an error")
			}
			s.finish(err)
		}
		s = nil
	case vmess.StatusKeepAlive:
		s = nil
	default:
		return E.New("unexpected frame: ", status)
	}
	if option&vmess.OptionData == 0 {
		return nil
	}
	if _, err := io.ReadFull(reader, header[:2]); err != nil {
		return err
	}
	dataLen := int(binary.BigEndian.Uint16(header[:]))
	if s == nil || dataLen == 0 {
		_, err := reader.Discard(dataLen)
		return err
	}
	data := buf.NewSize(dataLen)
	if _, err := data.ReadFullFrom(reader, dataLen); err != nil {
		data.Release()
		return err
	}
	if !source.IsValid() {
		source = s.destination
	}
	if !s.deliver(data, source.Unwrap()) && c.remove(s) {
		s.finish(E.New("multiplex: nothing read for ", stallTimeout, ", and the connections beside it waited"))
		c.sendEnd(id, true)
	}
	return nil
}
