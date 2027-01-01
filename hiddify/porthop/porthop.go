// Package porthop is a UDP connection that sends from a new local port after a few packets, for filters that cut a
// flow, the addresses and ports of both sides, after some number of them. It is the mode packetLocal of the finalmask
// "udphop" in GFW-knocker's Xray-core (https://github.com/GFW-knocker/Xray-core,
// transport/internet/finalmask/udphop/conn.go at 9e41dadeb91d, Mozilla Public License 2.0).
//
// It knows nothing of the protocol above it, which has to go on when its client moves, as QUIC and WireGuard do. Package
// hiddify/portrotate is for WireGuard alone and moves with its handshakes, and common/portrotate is for DNS, where each
// answer comes to the port that asked.
//
// Different from Xray: the ports that are open are bounded, no timer runs while the connection is quiet, a port that
// fails is left at the next packet, and a new server address comes with a new local port.
package porthop

import (
	"context"
	"math/rand/v2"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/pipe"
)

const (
	// keep is how long a port that was left is still read after the last packet on it. Servers differ in where they
	// answer a client that moves: QUIC ones may stay with the address they know, often the first, while WireGuard
	// follows the newest. So the port that received last is kept however long the connection is quiet.
	keep = 10 * time.Second
	// maxLeft bounds the ports that were left and are still read: each is a socket, and an upload leaves many in a second.
	maxLeft          = 128
	maxLeftLowMemory = 32
	// resends is how many times in a row the last packet is sent again while nothing arrives. The wait doubles each time.
	resends = 4
	// maxPacket is the longest packet that is read, as in Xray's masks.
	maxPacket = 4096
)

// Range is a number between From and To, which is picked anew each time. The zero Range is off.
type Range struct{ From, To int }

func (r Range) pick() int { return r.From + rand.IntN(r.To-r.From+1) }

// Options tell when to go to the next port.
type Options struct {
	// Packets is after how many packets sent from a port. Required.
	Packets Range
	// Received is after how many packets that arrived on any port since the last move.
	Received Range
	// Resend is the wait in milliseconds for anything to arrive after the last packet, which then goes out again from
	// a new port, as it is: for protocols that drop a packet they have seen, as QUIC and WireGuard do.
	Resend Range
	// Interval is the seconds after which the next port sends to another address of the server.
	Interval Range
}

// OpenFunc opens a socket, and returns the address to send to with it: another one of the server with newAddress.
type OpenFunc func(ctx context.Context, newAddress bool) (net.PacketConn, net.Addr, error)

// Conn is a net.PacketConn over the ports, that sends to the address of its OpenFunc whatever it is told.
type Conn struct {
	options  Options
	open     OpenFunc
	onError  func(error)
	ctx      context.Context
	cancel   context.CancelFunc
	started  time.Time
	received chan packet
	deadline pipe.Deadline
	heard    atomic.Int64 // packets received on any port

	access   sync.Mutex
	closed   bool
	current  *port
	left     []*port
	sweeping bool // a timer for left runs

	sent      int   // from current
	limit     int   // of sent
	heardThen int64 // heard, when current was opened
	heardMost int64 // what heard may be before the next move
	hopAt     time.Duration

	last        []byte        // the last packet sent
	lastAt      time.Duration // when it was, again or not
	lastHeard   int64         // heard, when it was sent first
	resentHeard int64         // heard, when one was last sent again
	resent      int           // times in a row without an answer
	resendTimer *time.Timer
	resendArmed bool
}

type port struct {
	net.PacketConn
	to      net.Addr
	leftAt  time.Duration
	heardAt atomic.Int64 // a time.Duration
	failed  atomic.Bool
}

func (p *port) activeAt() time.Duration { return max(p.leftAt, time.Duration(p.heardAt.Load())) }

type packet struct {
	buffer *[maxPacket]byte
	n      int
	from   net.Addr
}

var buffers = sync.Pool{New: func() any { return new([maxPacket]byte) }}

// New opens the first port. onError is told why a later one could not be opened: the connection then stays on the port it
// has, and tries again after as many packets.
func New(ctx context.Context, options Options, open OpenFunc, onError func(error)) (*Conn, error) {
	socket, to, err := open(ctx, false)
	if err != nil {
		return nil, err
	}
	c := &Conn{
		options: options, open: open, onError: onError,
		started: time.Now(), received: make(chan packet), deadline: pipe.MakeDeadline(),
	}
	// the later ports are opened long after the packet that needed the first one
	c.ctx, c.cancel = context.WithCancel(context.WithoutCancel(ctx))
	c.current = &port{PacketConn: socket, to: to}
	c.renew()
	c.nextHop()
	go c.read(c.current)
	return c, nil
}

func (c *Conn) now() time.Duration { return time.Since(c.started) }

// renew starts to count anew; c.access is held.
func (c *Conn) renew() {
	c.sent, c.limit = 0, c.options.Packets.pick()
	c.heardThen = c.heard.Load()
	c.heardMost = int64(c.options.Received.pick())
}

func (c *Conn) nextHop() {
	c.hopAt = c.now() + time.Duration(c.options.Interval.pick())*time.Second
}

func (c *Conn) hopDue() bool { return c.options.Interval.From > 0 && c.now() >= c.hopAt }

// spent tells whether the next packet needs a new port. What was received counts on all ports together: answers reach a
// new one only a round trip after it was first used. c.access is held.
func (c *Conn) spent() bool {
	return c.sent >= c.limit || c.heardMost > 0 && c.heard.Load()-c.heardThen >= c.heardMost || c.current.failed.Load() || c.hopDue()
}

// move sends from a new port from now on, and keeps the old one for what is on its way to it; c.access is held.
func (c *Conn) move() {
	c.renew() // whatever happens: the next attempt is a full allowance away
	newAddress := c.hopDue()
	if newAddress {
		c.nextHop()
	}
	socket, to, err := c.open(c.ctx, newAddress)
	if err != nil {
		if c.ctx.Err() == nil {
			c.onError(err)
		}
		return
	}
	if c.ctx.Err() != nil { // Close waits for c.access
		socket.Close()
		return
	}
	c.current.leftAt = c.now()
	c.left = append(c.left, c.current)
	c.current = &port{PacketConn: socket, to: to}
	go c.read(c.current)
	c.sweep()
}

// sweep closes the ports in left that went quiet, and the quietest ones of too many; c.access is held.
func (c *Conn) sweep() {
	newest := c.current // of those that received
	for _, p := range c.left {
		if p.heardAt.Load() > newest.heardAt.Load() {
			newest = p
		}
	}
	now := c.now()
	c.left = slices.DeleteFunc(c.left, func(p *port) bool {
		quiet := p.failed.Load() || p != newest && now-p.activeAt() >= keep
		if quiet {
			p.Close()
		}
		return quiet
	})
	most := maxLeft
	if common.LowMemory {
		most = maxLeftLowMemory
	}
	for len(c.left) > most {
		quietest := -1
		for i, p := range c.left {
			if p != newest && (quietest < 0 || p.activeAt() < c.left[quietest].activeAt()) {
				quietest = i
			}
		}
		c.left[quietest].Close()
		c.left = slices.Delete(c.left, quietest, quietest+1)
	}
	if !c.sweeping && slices.ContainsFunc(c.left, func(p *port) bool { return p != newest }) {
		c.sweeping = true
		time.AfterFunc(keep/2, func() {
			c.access.Lock()
			defer c.access.Unlock()
			c.sweeping = false
			if !c.closed {
				c.sweep()
			}
		})
	}
}

func (c *Conn) read(p *port) {
	for {
		buffer := buffers.Get().(*[maxPacket]byte)
		n, from, err := p.ReadFrom(buffer[:])
		if err != nil {
			buffers.Put(buffer)
			p.failed.Store(true)
			return
		}
		p.heardAt.Store(int64(c.now()))
		c.heard.Add(1)
		select {
		case c.received <- packet{buffer, n, from}:
		case <-c.ctx.Done():
			buffers.Put(buffer)
			return
		}
	}
}

func (c *Conn) ReadFrom(b []byte) (int, net.Addr, error) {
	select { // closed is closed, and late is late, whatever else is ready
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	case <-c.deadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	default:
	}
	select {
	case p := <-c.received:
		defer buffers.Put(p.buffer)
		return copy(b, p.buffer[:p.n]), p.from, nil
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	case <-c.deadline.Wait():
		return 0, nil, os.ErrDeadlineExceeded
	}
}

func (c *Conn) WriteTo(b []byte, _ net.Addr) (int, error) {
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		return 0, net.ErrClosed
	}
	if c.spent() {
		c.move()
	}
	c.sent++
	p := c.current
	if c.options.Resend.From > 0 {
		c.last = append(c.last[:0], b...)
		c.lastAt = c.now()
		c.lastHeard = c.heard.Load()
		if !c.resendArmed {
			c.armResend(c.resendWait(0))
		}
	}
	c.access.Unlock()
	// a port that was just left stays open for a while, so this needs no lock
	return p.WriteTo(b, p.to)
}

func (c *Conn) armResend(wait time.Duration) {
	c.resendArmed = true
	if c.resendTimer == nil {
		c.resendTimer = time.AfterFunc(wait, c.resendLast)
	} else {
		c.resendTimer.Reset(wait)
	}
}

// resendWait is the wait for an answer after so many resends in a row.
func (c *Conn) resendWait(resent int) time.Duration {
	return time.Duration(c.options.Resend.pick()) * time.Millisecond << resent
}

// resendLast sends the last packet again from a new port when nothing has arrived since. Otherwise the timer rests until
// the next write.
func (c *Conn) resendLast() {
	c.access.Lock()
	c.resendArmed = false
	heard := c.heard.Load()
	if heard != c.resentHeard {
		c.resent = 0
	}
	if c.closed || heard != c.lastHeard || c.resent >= resends {
		c.access.Unlock()
		return
	}
	// the timer may be that of an earlier packet than the last
	if left := c.resendWait(c.resent) - (c.now() - c.lastAt); left > 0 {
		c.armResend(left)
		c.access.Unlock()
		return
	}
	c.resent++
	c.resentHeard = heard
	c.move()
	c.lastAt = c.now()
	c.armResend(c.resendWait(c.resent))
	c.sent++
	p, last := c.current, slices.Clone(c.last)
	c.access.Unlock()
	_, _ = p.WriteTo(last, p.to) // lost, as the one before it
}

func (c *Conn) Close() error {
	c.cancel() // a port may be being opened, with c.access held
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	if c.resendTimer != nil {
		c.resendTimer.Stop()
	}
	for _, p := range c.left {
		p.Close()
	}
	c.left = nil
	return c.current.Close()
}

func (c *Conn) LocalAddr() net.Addr {
	c.access.Lock()
	defer c.access.Unlock()
	return c.current.LocalAddr()
}

func (c *Conn) SetDeadline(t time.Time) error { return c.SetReadDeadline(t) }

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.deadline.Set(t)
	return nil
}

// SetWriteDeadline does nothing: a UDP write does not wait for the peer.
func (c *Conn) SetWriteDeadline(time.Time) error { return nil }
