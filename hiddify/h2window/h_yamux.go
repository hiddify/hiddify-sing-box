package h2window

import (
	"encoding/binary"
	"net"
	"sync"
	"time"
)

// yamux's frames: version, type, flags (2), stream (4), and the length of the data, or by how much the
// window grows. Only data has a payload.
const (
	yamuxHeaderLen = 12

	yamuxData         = 0x0
	yamuxWindowUpdate = 0x1

	yamuxFlagSYN = 0x1
	yamuxFlagACK = 0x2
	yamuxFlagRST = 0x8
	yamuxFlagEnd = 0x4 | yamuxFlagRST // or FIN

	// YamuxWindow is the window a yamux client is to count with. It tells the server half a window at a
	// time, so no more than half may be granted before it does. It keeps what waits in a buffer that doubles,
	// which takes up to twice as much.
	YamuxWindow = 2 << 20
)

// YamuxConn is a client's connection to a yamux server. Every yamux stream starts with a window of 256 KB,
// and a client that wants more allows it at once, for all streams and for good. So YamuxConn keeps the
// client's WINDOW_UPDATE frames back and grants, as Conn does, what is read, and more while there is memory.
type YamuxConn struct {
	net.Conn
	streams *Streams

	writeAccess sync.Mutex // guards the rest but the reader's
	skip        int        // bytes of the client's frame until its next one
	grants      []byte     // frames of our own that wait for its end
	held        []byte     // the start of a header of which the rest is to come
	out         []byte     // of Write, kept for the next one

	header   [yamuxHeaderLen]byte
	have     int
	incoming int // how much of a frame's data is to come

	rttAccess   sync.Mutex
	opened      uint32 // the first stream, of which the answer tells the round trip
	openedAt    time.Time
	trafficThen int64
	rtt         time.Duration
}

// NewYamuxConn is for the connection the yamux client uses, inside TLS. It is nil where windows are not
// held back, and with so little memory that what a window starts with is much already. Whoever reads the streams says what was read with Consumed.
func NewYamuxConn(conn net.Conn) *YamuxConn {
	if !Enabled || firstWindow() < startWindow {
		return nil
	}
	streams := newStreams(startWindow, YamuxWindow/2)
	streams.conn.doubled = true
	return &YamuxConn{Conn: conn, streams: streams}
}

func (c *YamuxConn) Upstream() any { return c.Conn }

func (c *YamuxConn) Close() error {
	c.streams.Close()
	return c.Conn.Close()
}

func (c *YamuxConn) Write(p []byte) (int, error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	data := p
	if len(c.held) > 0 {
		data = append(c.held, p...)
		c.held = nil
	}
	out := c.out[:0]
	for len(data) > 0 {
		if c.skip > 0 {
			n := min(c.skip, len(data))
			if len(out) > 0 {
				if err := c.send(out); err != nil {
					return 0, err
				}
				out = out[:0]
			}
			if err := c.send(data[:n]); err != nil {
				return 0, err
			}
			c.skip -= n
			data = data[n:]
			continue
		}
		if len(data) < yamuxHeaderLen {
			c.held = append([]byte(nil), data...)
			break
		}
		out = append(out, c.change(data[:yamuxHeaderLen])...)
		data = data[yamuxHeaderLen:]
	}
	if c.skip == 0 {
		out = append(out, c.grants...)
		c.grants = c.grants[:0]
	}
	c.out = out
	return len(p), c.send(out)
}

// send needs writeAccess.
func (c *YamuxConn) send(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	traffic.Add(int64(len(data)))
	_, err := c.Conn.Write(data)
	return err
}

// change is what to send for a header of the client: itself, without its increment, or nothing.
func (c *YamuxConn) change(header []byte) []byte {
	kind, flags, id := header[1], binary.BigEndian.Uint16(header[2:]), binary.BigEndian.Uint32(header[4:])
	if flags&yamuxFlagSYN != 0 {
		c.rttAccess.Lock()
		if c.openedAt.IsZero() {
			c.opened, c.openedAt, c.trafficThen = id, time.Now(), traffic.Load()
		}
		c.rttAccess.Unlock()
	}
	if flags&yamuxFlagRST != 0 {
		c.streams.Done(id)
	}
	switch kind {
	case yamuxData:
		c.skip = int(binary.BigEndian.Uint32(header[8:]))
	case yamuxWindowUpdate:
		if flags == 0 {
			return nil
		}
		header = append([]byte(nil), header...) // it is the caller's
		binary.BigEndian.PutUint32(header[8:], 0)
	}
	return header
}

// Consumed tells that n bytes of a stream were read, once the client has counted them.
func (c *YamuxConn) Consumed(id uint32, n int) {
	c.rttAccess.Lock()
	rtt := c.rtt
	c.rttAccess.Unlock()
	increment := c.streams.Read(id, int64(n), rtt)
	if increment <= 0 {
		return
	}
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	frame := [yamuxHeaderLen]byte{1: yamuxWindowUpdate}
	binary.BigEndian.PutUint32(frame[4:], id)
	binary.BigEndian.PutUint32(frame[8:], uint32(increment))
	if c.skip > 0 || len(c.held) > 0 {
		c.grants = append(c.grants, frame[:]...) // the client is in the middle of a frame
		return
	}
	_ = c.send(frame[:]) // the client finds a broken connection by itself
}

func (c *YamuxConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	traffic.Add(int64(n))
	c.scan(p[:n])
	if err != nil {
		if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
			c.streams.Close()
		}
	}
	return n, err
}

func (c *YamuxConn) scan(p []byte) {
	for len(p) > 0 {
		if c.incoming > 0 {
			n := min(c.incoming, len(p))
			c.incoming -= n
			p = p[n:]
			continue
		}
		n := copy(c.header[c.have:], p)
		c.have += n
		p = p[n:]
		if c.have < yamuxHeaderLen {
			return
		}
		c.have = 0
		flags, id := binary.BigEndian.Uint16(c.header[2:]), binary.BigEndian.Uint32(c.header[4:])
		if flags&yamuxFlagACK != 0 {
			c.answered(id)
		}
		if c.header[1] == yamuxData {
			c.incoming = int(binary.BigEndian.Uint32(c.header[8:]))
			if c.incoming > 0 && flags&yamuxFlagEnd == 0 {
				c.streams.Received(id, int64(c.incoming))
			}
		}
		if flags&yamuxFlagEnd != 0 && c.header[1] <= yamuxWindowUpdate {
			c.streams.Done(id)
		}
	}
}

func (c *YamuxConn) answered(id uint32) {
	c.rttAccess.Lock()
	defer c.rttAccess.Unlock()
	if c.rtt == 0 && id == c.opened && !c.openedAt.IsZero() {
		c.rtt = max(minRTT, leastRTT(c.Conn, time.Since(c.openedAt), traffic.Load()-c.trafficThen < quietTraffic))
	}
}
