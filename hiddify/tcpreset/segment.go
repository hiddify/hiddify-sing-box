//go:build linux || windows

package tcpreset

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"sync"
	"time"
)

// segment is a captured one, without data.
type segment struct {
	frame    []byte // Ethernet, IPv4 and TCP
	ip, tcp  int    // where they begin
	seq, ack uint32
	flags    byte
}

const (
	flagSYN = 0x02
	flagRST = 0x04
	flagACK = 0x10

	ethernetHeader = 14
	ipv4Header     = 20
	protocolTCP    = 6
	tcpHeader      = 20
)

func parseSegment(b []byte) (s segment, ok bool) {
	if len(b) < ethernetHeader+ipv4Header || binary.BigEndian.Uint16(b[12:]) != 0x0800 || b[ethernetHeader]>>4 != 4 {
		return s, false
	}
	s = segment{frame: b, ip: ethernetHeader}
	s.tcp = s.ip + int(b[s.ip]&15)*4
	if b[s.ip+9] != protocolTCP || len(b) < s.tcp+tcpHeader {
		return s, false
	}
	s.seq = binary.BigEndian.Uint32(b[s.tcp+4:])
	s.ack = binary.BigEndian.Uint32(b[s.tcp+8:])
	s.flags = b[s.tcp+13]
	return s, true
}

func (s *segment) ports() (from, to uint16) {
	return binary.BigEndian.Uint16(s.frame[s.tcp:]), binary.BigEndian.Uint16(s.frame[s.tcp+2:])
}

func sum16(sum uint32, b []byte) uint32 {
	for ; len(b) > 1; b = b[2:] {
		sum += uint32(binary.BigEndian.Uint16(b))
	}
	return sum
}

func checksum(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum)
}

// like returns a segment without options or data that goes the way of s. A ttl of 0 is
// for that of s.
func (s *segment) like(ttl int, flags byte, seq, ack uint32) []byte {
	b := make([]byte, ethernetHeader+ipv4Header+tcpHeader)
	copy(b, s.frame[:ethernetHeader+ipv4Header])
	ip, tcp := b[ethernetHeader:], b[ethernetHeader+ipv4Header:]
	ip[0] = 0x45
	binary.BigEndian.PutUint16(ip[2:], ipv4Header+tcpHeader)
	binary.BigEndian.PutUint16(ip[4:], uint16(rand.IntN(1<<16)))
	if ttl != 0 {
		ip[8] = byte(ttl)
	}
	ip[10], ip[11] = 0, 0
	binary.BigEndian.PutUint16(ip[10:], checksum(sum16(0, ip[:ipv4Header])))
	copy(tcp, s.frame[s.tcp:s.tcp+4])
	binary.BigEndian.PutUint32(tcp[4:], seq)
	binary.BigEndian.PutUint32(tcp[8:], ack)
	tcp[12] = tcpHeader / 4 << 4
	tcp[13] = flags
	if flags&flagRST == 0 {
		binary.BigEndian.PutUint16(tcp[14:], 1024)
	}
	binary.BigEndian.PutUint16(tcp[16:], checksum(sum16(sum16(protocolTCP+tcpHeader, ip[12:20]), tcp)))
	return b
}

// resetFlow is what a capture shows of one connection.
type resetFlow struct {
	open   segment // the first of this side
	answer segment // the first of the server
	alive  int     // segments of the server without data
	closed bool    // by the server
}

// resetCapture shows how connections to one server open.
type resetCapture struct {
	handle uintptr

	access sync.Mutex
	users  int
	used   time.Time
	flows  map[uint16]*resetFlow // by the local port
	wake   chan struct{}         // closed at each change
	err    error
}

func (c *resetCapture) changed() {
	close(c.wake)
	c.wake = make(chan struct{})
}

func (c *resetCapture) take(frame []byte, port uint16) {
	s, ok := parseSegment(frame)
	if !ok {
		return
	}
	c.access.Lock()
	defer c.access.Unlock()
	from, to := s.ports()
	if s.flags&(flagSYN|flagACK) == flagSYN && to == port {
		if flow := c.flows[from]; flow != nil && flow.open.seq == s.seq {
			return // repeated
		}
		if len(c.flows) > 5000 {
			clear(c.flows)
		}
		c.flows[from] = &resetFlow{open: s}
		return
	}
	flow := c.flows[to]
	switch {
	case flow == nil:
		return
	case s.flags&flagRST != 0:
		flow.closed = true
	case s.flags&flagSYN != 0:
		if flow.answer.frame != nil {
			return
		}
		flow.answer = s
	default:
		flow.alive++
	}
	c.changed()
}

// wait returns the connection from the local port once ready is true for it, or false
// after limit.
func (c *resetCapture) wait(ctx context.Context, port uint16, limit time.Duration, ready func(*resetFlow) bool) (resetFlow, bool, error) {
	timer := time.NewTimer(limit)
	defer timer.Stop()
	for {
		c.access.Lock()
		var flow resetFlow
		if known := c.flows[port]; known != nil {
			flow = *known
		}
		wake, err := c.wake, c.err
		c.access.Unlock()
		if err != nil {
			return flow, false, err
		}
		if ready(&flow) {
			return flow, true, nil
		}
		select {
		case <-wake:
		case <-timer.C:
			return flow, false, nil
		case <-ctx.Done():
			return flow, false, ctx.Err()
		}
	}
}

func (c *resetCapture) forget(port uint16) {
	c.access.Lock()
	defer c.access.Unlock()
	delete(c.flows, port)
}
