// Package h2frame keeps an HTTP/2 client's upload buffers small.
package h2frame

import (
	"encoding/binary"
	"net"
)

const (
	headerLen     = 9 // of a frame: length (3), type, flags, stream (4)
	settingLen    = 6 // of a SETTINGS entry: identifier (2), value (4)
	frameSettings = 0x4
	maxFrameSize  = 0x5 // SETTINGS_MAX_FRAME_SIZE
)

// smallest is 16384, as the value of a SETTINGS entry: the smallest SETTINGS_MAX_FRAME_SIZE the
// protocol allows, and what a client uses until the server announces another.
var smallest = [4]byte{0, 0, 0x40, 0}

// Conn is a client's connection to an HTTP/2 server whose larger SETTINGS_MAX_FRAME_SIZE the
// client does not take up. The setting is only leave to send larger frames (RFC 9113, 4.2).
//
// Go's HTTP/2 client holds a buffer of the server's frame size, up to 512 KB, for as long as a
// request with a body of unknown length is open, whatever goes through it, and has no option for
// it. A Go server (Xray) announces 1 MB, so every proxy connection over such a request held
// 512 KB: twenty of them took 10 MB of the 50 MB iOS gives a VPN process, which it then ended.
type Conn struct {
	net.Conn
	// where the reads are in the server's frames; only Read uses them, which one goroutine calls
	header   [headerLen]byte
	have     int  // how much of header is read
	left     int  // how much of the frame's payload is to come
	settings bool // the frame is a SETTINGS frame
	entry    [settingLen]byte
	entryLen int // how much of entry is read
}

// NewConn is for the connection the HTTP/2 client reads from, inside TLS.
func NewConn(conn net.Conn) *Conn {
	return &Conn{Conn: conn}
}

func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.scan(p[:n])
	return n, err
}

func (c *Conn) scan(p []byte) {
	for len(p) > 0 {
		if c.left == 0 {
			n := copy(c.header[c.have:], p)
			c.have += n
			p = p[n:]
			if c.have < headerLen {
				return
			}
			c.have, c.entryLen = 0, 0
			c.left = int(c.header[0])<<16 | int(c.header[1])<<8 | int(c.header[2])
			c.settings = c.header[3] == frameSettings
			continue
		}
		n := min(c.left, len(p))
		if c.settings {
			c.scanSettings(p[:n])
		}
		c.left -= n
		p = p[n:]
	}
}

// scanSettings goes byte by byte: an entry can come in two reads, and its first bytes are with the
// client before the last ones are here. Every value the protocol allows is at least smallest, so
// it needs no look at the value.
func (c *Conn) scanSettings(p []byte) {
	for i := range p {
		c.entry[c.entryLen] = p[i]
		if c.entryLen >= 2 && binary.BigEndian.Uint16(c.entry[:]) == maxFrameSize {
			p[i] = smallest[c.entryLen-2]
		}
		c.entryLen = (c.entryLen + 1) % settingLen
	}
}
