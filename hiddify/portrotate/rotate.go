// Package portrotate gives each handshake of a WireGuard session a local port of its own, and asks for a handshake
// after a number of packets on one port, so that a filter that cuts long UDP flows sees short ones only. It is the
// "wrotation" of the WireGuard outbound of GFW-knocker's Xray-core
// (https://github.com/GFW-knocker/Xray-core, proxy/wireguard/rotation.go at bc128a4d65a6, Mozilla Public License 2.0).
//
// It works with any WireGuard server, unlike package portroam, which needs the addresses of WARP: the server learns
// the new port from the handshake. The session goes on over the old port until the new one is ready.
package portrotate

import (
	"context"
	"encoding/binary"
	"net"
	"sync"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	typeInitiation = 1
	typeResponse   = 2
	typeData       = 4

	initiationSize = 148
	responseSize   = 92
	keepaliveSize  = 32 // a data packet with nothing in it, which nobody answers

	// linger is how long a port is read after another one took over.
	linger = 3 * time.Second
	// minGap is the least time between two handshakes: servers ignore one that follows within 20 ms.
	minGap = 40 * time.Millisecond
	// The wait for the answer to a handshake: firstWait before the round trip is known, then three of them, doubled
	// with each of tries. After those the device goes on with its own timing.
	firstWait = time.Second
	minWait   = 300 * time.Millisecond
	maxWait   = 5 * time.Second
	tries     = 5

	backlog    = 256
	packetMost = 65535
)

// Dialer makes packet connections that change their local port. After limit packets on one port, rekey is called,
// which has to make the device start a handshake at once and keep its session (Peer.Rekey of sing-wireguard).
func Dialer(dialer N.Dialer, limit int, rekey func()) N.Dialer {
	return &rotateDialer{dialer, limit, rekey}
}

type rotateDialer struct {
	N.Dialer
	limit int
	rekey func()
}

func (d *rotateDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	c := &conn{limit: d.limit, rekey: d.rekey, ports: map[*port]bool{}, received: make(chan packet, backlog)}
	// the later ports are opened long after the packet that needed the first one
	c.ctx, c.cancel = context.WithCancel(context.WithoutCancel(ctx))
	c.open = func() (net.PacketConn, error) { return d.Dialer.ListenPacket(c.ctx, destination) }
	first, err := c.newPort()
	if err != nil {
		c.cancel()
		return nil, err
	}
	c.active, c.next = first, first
	c.local = first.LocalAddr()
	return c, nil
}

type port struct {
	net.PacketConn
	sent int
	used bool // by a handshake
}

type packet struct {
	data []byte
	from net.Addr
}

// conn is the packet connection of one session.
type conn struct {
	limit    int
	rekey    func()
	open     func() (net.PacketConn, error)
	ctx      context.Context
	cancel   context.CancelFunc
	local    net.Addr
	received chan packet
	opening  sync.Mutex // one new port at a time

	access    sync.Mutex
	ports     map[*port]bool
	active    *port // that the session uses
	next      *port // of the last handshake, or of the noise before the one to come
	replyOn   *port // where the server's own handshake came in
	handshake uint32
	startedAt time.Time
	waiting   bool // for the answer to it
	failed    int  // handshakes in a row without an answer
	asked     bool // for one that has not started
	rtt       time.Duration
	unheard   time.Time // since when data has no answer
	checking  bool      // a timer for unheard runs
}

func (c *conn) newPort() (*port, error) {
	socket, err := c.open()
	if err != nil {
		return nil, err
	}
	p := &port{PacketConn: socket}
	c.access.Lock()
	defer c.access.Unlock()
	if c.ctx.Err() != nil {
		socket.Close()
		return nil, net.ErrClosed
	}
	c.ports[p] = true
	go c.read(p)
	return p, nil
}

func (c *conn) read(p *port) {
	buffer := make([]byte, packetMost)
	for {
		n, from, err := p.ReadFrom(buffer)
		if err != nil {
			c.lost(p)
			return
		}
		if n == 0 {
			continue
		}
		data := append([]byte(nil), buffer[:n]...)
		c.heard(p, data)
		select {
		case c.received <- packet{data, from}:
		case <-c.ctx.Done():
			return
		}
	}
}

// heard looks at a packet the device is about to get.
func (c *conn) heard(p *port, data []byte) {
	c.access.Lock()
	defer c.access.Unlock()
	switch {
	case data[0] == typeData:
		c.unheard = time.Time{}
	case data[0] == typeInitiation && len(data) == initiationSize:
		c.replyOn = p
	case data[0] == typeResponse && len(data) == responseSize:
		// It may come in on the port before: the server sends to where the last packet it got was from, which can be
		// one that was on its way when the handshake started.
		if !c.waiting || binary.LittleEndian.Uint32(data[8:]) != c.handshake {
			return
		}
		c.waiting, c.failed = false, 0
		c.rtt = time.Since(c.startedAt)
		c.unheard = time.Time{}
		c.use(c.next)
	}
}

// use makes the session go on over p; c.access is held.
func (c *conn) use(p *port) {
	before := c.active
	c.active = p
	if before != p {
		c.retire(before)
	}
}

// retire closes p once what is on its way to it came in; c.access is held.
func (c *conn) retire(p *port) {
	time.AfterFunc(linger, func() {
		c.access.Lock()
		defer c.access.Unlock()
		if c.ports[p] && p != c.active && p != c.next {
			delete(c.ports, p)
			p.Close()
		}
	})
}

// lost is called when p ended.
func (c *conn) lost(p *port) {
	c.access.Lock()
	defer c.access.Unlock()
	if !c.ports[p] || c.ctx.Err() != nil {
		return // it was closed here
	}
	delete(c.ports, p)
	p.Close()
	if p == c.active && !c.waiting {
		c.ask()
	}
}

func (c *conn) ReadFrom(b []byte) (int, net.Addr, error) {
	select {
	case p := <-c.received:
		return copy(b, p.data), p.from, nil
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

func (c *conn) WriteTo(b []byte, to net.Addr) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	isInitiation := b[0] == typeInitiation && len(b) == initiationSize
	isResponse := b[0] == typeResponse && len(b) == responseSize
	isData := b[0] == typeData && len(b) >= keepaliveSize
	if !isResponse && !isData { // a handshake, or the noise before it, which goes the same way
		p, err := c.handshakePort()
		if err != nil {
			return 0, err
		}
		if isInitiation {
			c.started(p, binary.LittleEndian.Uint32(b[4:]))
		}
		return p.WriteTo(b, to)
	}
	c.access.Lock()
	if isResponse && c.replyOn != nil && c.ports[c.replyOn] {
		c.use(c.replyOn)
	}
	p := c.active
	p.sent++
	if isData {
		if p.sent >= c.limit && !c.waiting {
			c.ask()
		}
		if len(b) > keepaliveSize && c.unheard.IsZero() {
			c.unheard = time.Now()
			if !c.checking {
				c.checking = true
				time.AfterFunc(c.answerWait(), c.checkAnswer)
			}
		}
	}
	c.access.Unlock()
	return p.WriteTo(b, to)
}

// handshakePort is a port that no handshake used yet.
func (c *conn) handshakePort() (*port, error) {
	c.opening.Lock()
	defer c.opening.Unlock()
	c.access.Lock()
	p := c.next
	fresh := c.ports[p] && !p.used
	c.access.Unlock()
	if fresh {
		return p, nil
	}
	p, err := c.newPort()
	if err != nil {
		return nil, err
	}
	c.access.Lock()
	defer c.access.Unlock()
	before := c.next
	c.next = p
	if before != c.active {
		c.retire(before)
	}
	return p, nil
}

func (c *conn) started(p *port, handshake uint32) {
	c.access.Lock()
	defer c.access.Unlock()
	p.used = true
	c.handshake, c.startedAt = handshake, time.Now()
	c.waiting, c.asked = true, false
	wait := firstWait
	if c.rtt > 0 {
		wait = max(3*c.rtt, minWait)
	}
	time.AfterFunc(min(wait<<c.failed, maxWait), func() {
		c.access.Lock()
		defer c.access.Unlock()
		if c.waiting && c.handshake == handshake && c.failed < tries {
			c.failed++
			c.ask()
		}
	})
}

// ask makes the device start a handshake; c.access is held.
func (c *conn) ask() {
	if c.asked {
		return
	}
	c.asked = true
	time.AfterFunc(minGap-time.Since(c.startedAt), func() {
		if c.ctx.Err() == nil {
			c.rekey()
		}
	})
}

func (c *conn) answerWait() time.Duration {
	return max(4*c.rtt, time.Second)
}

// checkAnswer asks for a handshake when what was sent got nothing back: the filter cut the flow.
func (c *conn) checkAnswer() {
	c.access.Lock()
	defer c.access.Unlock()
	if c.ctx.Err() != nil || c.unheard.IsZero() {
		c.checking = false
		return
	}
	if left := c.answerWait() - time.Since(c.unheard); left > 0 {
		time.AfterFunc(left, c.checkAnswer)
		return
	}
	c.checking = false
	c.unheard = time.Time{}
	if !c.waiting {
		c.ask()
	}
}

func (c *conn) Close() error {
	c.access.Lock()
	defer c.access.Unlock()
	c.cancel()
	for p := range c.ports {
		p.Close()
	}
	clear(c.ports)
	return nil
}

func (c *conn) LocalAddr() net.Addr              { return c.local }
func (c *conn) SetDeadline(time.Time) error      { return nil }
func (c *conn) SetReadDeadline(time.Time) error  { return nil }
func (c *conn) SetWriteDeadline(time.Time) error { return nil }
