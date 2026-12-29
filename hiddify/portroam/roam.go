// Package portroam moves a WireGuard session to WARP from one of its addresses to another while it is in use.
//
// Some lines (seen in Iran in December 2026) let a UDP flow to WARP carry 12 to 290 KB and drop it for good after that.
// Another address or port is a new flow with a new allowance, but WARP does not take a session there as WireGuard's
// roaming would have it: a flow reaches one of the many machines of a site by a hash of its addresses, and only the
// machine the handshake was made with knows the session. On a site with some 15 machines, as Yerevan's, one flow in 15
// reaches the same machine; in Frankfurt it is one in 800.
//
// All addresses of a /24 of WARP lead to the same site, each with some 50 ports. So while the flow in use fills up,
// small questions (Roamer.SetProbe) leave through the tunnel, each to another address and port. Those that reach the
// machine are answered: from then on the session goes on there, and the server follows, as the packets are authentic.
// Nothing is negotiated, and connections in the tunnel notice nothing. It takes one socket: with a new local port for
// each question it worked as well, but took hundreds, and the filter soon dropped everything to the one address.
package portroam

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	// ProbeSize is the size of the inner packet of a probe, and probeWire what WireGuard makes of it. Another packet
	// of that size may be taken for one while probes are awaited; it is then lost, as packets are now and then.
	ProbeSize = 112
	probeWire = ProbeSize + 32

	// The filter counts bytes, both ways together: about every second flow ended after 44 to 52 KB, the others after 90 to
	// 290 KB. What is on the way when a flow is left counts too.
	flowBytes = 34 << 10
	// The packets leave over all flows that were answered in turn, and the server answers the one it heard last. Over one
	// at a time, 100 packets were on the way to it when it had to be left.
	poolSize = 12

	probeRound    = 12 // probes at once
	probePause    = 40 * time.Millisecond
	probeMost     = 240                    // without any answer; then it rests
	flowsMost     = 6000                   // that one local port tries: then it has seen half of the addresses
	socketRest    = 10 * time.Second       // what is on the way to a local port that was left
	silentLimit   = 2 * time.Second        // nothing came: a handshake goes to a new address
	deadPackets   = 4                      // that a flow sent and got nothing for: it was cut early, as some are
	deadAfter     = 300 * time.Millisecond // nothing at all came: all flows were cut, or the last packet was lost with one
	initiationLen = 148
	keepaliveLen  = 32 // a data packet with nothing in it, which nobody answers

	receiveBacklog = 256
	packetMost     = 2048
)

// Variables for the tests.
var (
	probeRest = 5 * time.Second // the filter may have had enough, or the site has too many machines
	// restAfter is how long nothing must have come for the tunnel to rest: then a keepalive keeps one flow open.
	restAfter = 20 * time.Second
)

// Roamer steers the connections of one tunnel. It is put into the context the tunnel is made with.
type Roamer struct {
	probe   atomic.Pointer[func() error]
	tried   atomic.Int64 // probes since the last answer
	probes  atomic.Int64
	hits    atomic.Int64
	moves   atomic.Int64
	without atomic.Bool
}

type roamerKey struct{}

func ContextWith(ctx context.Context, roamer *Roamer) context.Context {
	return context.WithValue(ctx, roamerKey{}, roamer)
}

func FromContext(ctx context.Context) *Roamer {
	roamer, _ := ctx.Value(roamerKey{}).(*Roamer)
	return roamer
}

// SetProbe sets what sends one question of ProbeSize bytes through the tunnel, whose answer comes through it too.
func (r *Roamer) SetProbe(probe func() error) { r.probe.Store(&probe) }

// Stats are the probes that left, and those that were answered.
func (r *Roamer) Stats() (probes, answered int64) { return r.probes.Load(), r.hits.Load() }

// Moves is how often the session went on over another flow.
func (r *Roamer) Moves() int64 { return r.moves.Load() }

// NoWay reports whether the last probeMost probes were not answered.
func (r *Roamer) NoWay() bool { return r.without.Load() }

// Dialer makes packet connections that roam. A nil Roamer returns dialer.
func (r *Roamer) Dialer(dialer N.Dialer) N.Dialer {
	if r == nil {
		return dialer
	}
	return &roamDialer{dialer, r}
}

type roamDialer struct {
	N.Dialer
	roamer *Roamer
}

func (d *roamDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	destination = destination.Unwrap()
	if !destination.Addr.Is4() { // another address of an IPv6 network may be another site
		return d.Dialer.ListenPacket(ctx, destination)
	}
	c := &conn{
		roamer: d.roamer, server: destination.AddrPort(), received: make(chan packet, receiveBacklog), wake: make(chan struct{}, 1),
		open: func(ctx context.Context) (net.PacketConn, error) { return d.Dialer.ListenPacket(ctx, destination) },
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	if err := c.newSocket(); err != nil {
		c.cancel()
		return nil, err
	}
	c.last = &flow{socket: c.socket, server: c.server, heard: true, heardAt: time.Now()}
	c.flows[c.server] = c.last
	c.lastHeard = time.Now()
	go c.search()
	return c, nil
}

// conn is one packet connection of the tunnel, whose packets go to many addresses of the server.
type conn struct {
	roamer   *Roamer
	server   netip.AddrPort // the one the tunnel knows
	open     func(ctx context.Context) (net.PacketConn, error)
	ctx      context.Context
	cancel   context.CancelFunc
	received chan packet
	wake     chan struct{}

	access    sync.Mutex
	socket    net.PacketConn
	flows     map[netip.AddrPort]*flow // of socket
	pool      []*flow                  // that were answered and are not used up
	turn      int
	last      *flow // the one to use when the pool is empty
	awaited   int   // probes that were asked for and did not come by yet
	lastHeard time.Time
	unheard   int    // packets sent since that want an answer
	asked     uint64 // all of those
	gaveUp    uint64 // of asked, when the last probes were in vain
	looking   bool   // search looks again by itself
}

type flow struct {
	socket  net.PacketConn
	server  netip.AddrPort
	bytes   int // both ways
	unheard int // packets sent since the last one came
	heard   bool
	heardAt time.Time
}

type packet struct {
	data []byte
	from net.Addr
}

// newSocket is called with access held, or before others know c. The one before is closed when its flows are used up.
func (c *conn) newSocket() error {
	socket, err := c.open(c.ctx)
	if err != nil {
		return err
	}
	if c.socket != nil {
		c.closeLater(c.socket)
	}
	flows := make(map[netip.AddrPort]*flow)
	c.socket, c.flows = socket, flows
	context.AfterFunc(c.ctx, func() { socket.Close() })
	go c.receive(socket, flows)
	return nil
}

func (c *conn) closeLater(socket net.PacketConn) {
	time.AfterFunc(socketRest, func() {
		c.access.Lock()
		defer c.access.Unlock()
		uses := func(f *flow) bool { return f.socket == socket }
		if uses(c.last) || slices.ContainsFunc(c.pool, uses) {
			if c.ctx.Err() == nil {
				c.closeLater(socket)
			}
			return
		}
		socket.Close()
	})
}

func (c *conn) receive(socket net.PacketConn, flows map[netip.AddrPort]*flow) {
	buffer := make([]byte, packetMost)
	from := net.UDPAddrFromAddrPort(c.server) // for the tunnel nothing changes
	for {
		n, address, err := socket.ReadFrom(buffer)
		c.access.Lock()
		if err != nil {
			if c.socket == socket {
				c.cancel() // as with one connection: the tunnel opens another
			}
			c.access.Unlock()
			return
		}
		server := M.SocksaddrFromNet(address).Unwrap().AddrPort()
		c.lastHeard, c.unheard = time.Now(), 0
		if f := flows[server]; f != nil {
			f.bytes += n
			f.unheard, f.heardAt = 0, c.lastHeard
			if !f.heard {
				f.heard = true
				c.roamer.hits.Add(1)
				c.pool = append(c.pool, f)
				c.roamer.tried.Store(0)
				c.roamer.without.Store(false)
			}
		}
		c.access.Unlock()
		select {
		case c.received <- packet{append([]byte(nil), buffer[:n]...), from}:
		case <-c.ctx.Done():
			return
		}
	}
}

// newFlow is to an address and port that the socket has not used; called with access held.
func (c *conn) newFlow() *flow {
	if len(c.flows) >= flowsMost {
		if c.newSocket() != nil {
			return nil
		}
	}
	for {
		address := c.server.Addr().As4()
		address[3] = byte(1 + rand.IntN(254))
		server := netip.AddrPortFrom(netip.AddrFrom4(address), serverPorts[rand.IntN(len(serverPorts))])
		if c.flows[server] == nil {
			f := &flow{socket: c.socket, server: server}
			c.flows[server] = f
			return f
		}
	}
}

func (c *conn) WriteTo(p []byte, _ net.Addr) (int, error) {
	if c.ctx.Err() != nil {
		return 0, net.ErrClosed
	}
	keepalive := len(p) == keepaliveLen
	c.access.Lock()
	var f *flow
	switch {
	case keepalive:
		f = c.restingFlow()
	case c.awaited > 0 && len(p) == probeWire:
		c.awaited--
		c.roamer.probes.Add(1)
		f = c.newFlow()
	case len(p) == initiationLen && p[0] == 1 && c.unheard > 2 && time.Since(c.lastHeard) > silentLimit:
		// the session is dead, or was cut off: it is made again, on a flow that is not
		if f = c.newFlow(); f != nil {
			f.heard, f.heardAt = true, time.Now()
			c.last, c.pool = f, nil
		}
	}
	if f == nil {
		f = c.nextFlow()
	}
	f.bytes += len(p)
	if !keepalive {
		f.unheard++
		if len(p) != probeWire { // a probe is not answered more often than not
			c.unheard++
			c.asked++
		}
		if c.wanting() || c.unheard > 0 && !c.looking {
			select {
			case c.wake <- struct{}{}:
			default:
			}
		}
	}
	c.access.Unlock()
	return f.socket.WriteTo(p, net.UDPAddrFromAddrPort(f.server))
}

// nextFlow takes the flows of the pool in turn, and those out of it that carried enough or are dead. Called with access held.
func (c *conn) nextFlow() *flow {
	for len(c.pool) > 0 {
		c.turn = (c.turn + 1) % len(c.pool)
		f := c.pool[c.turn]
		if f.bytes < flowBytes && f.unheard < deadPackets {
			c.last = f
			return f
		}
		c.pool = slices.Delete(c.pool, c.turn, c.turn+1)
		c.roamer.moves.Add(1)
	}
	return c.last
}

// restingFlow is the flow for a keepalive of a tunnel at rest: the one heard last, which it keeps open. The others
// are left, as a mobile network forgets them soon. It is nil while the tunnel is in use. Called with access held.
//
// A keepalive counted as a packet that got no answer, so each had all flows left and twelve others looked for: some
// 180 packets every 25 seconds on a phone nobody used, and 34 a second for good where none was found
// (hiddify-app#3147).
func (c *conn) restingFlow() *flow {
	if time.Since(c.lastHeard) < restAfter {
		return nil
	}
	for _, f := range c.pool {
		if f.heardAt.After(c.last.heardAt) {
			c.last = f
		}
	}
	c.pool = nil
	return c.last
}

// wanting reports whether more flows are needed: from half of what the first one carries on.
func (c *conn) wanting() bool {
	return len(c.pool) < poolSize && (len(c.pool) > 0 || c.last.bytes >= flowBytes/2)
}

// search looks for flows as long as fewer than spares wait. It looks again by itself only while an answer is
// awaited, as the tunnel may have nothing to send meanwhile: it waits for what the flow would bring. A tunnel at rest
// is not woken for it, nor are probes sent for one that asked for nothing since the last ones were in vain.
func (c *conn) search() {
	again := time.NewTimer(deadAfter / 2)
	defer again.Stop()
	for {
		select {
		case <-c.ctx.Done():
			return
		case <-c.wake:
		case <-again.C:
		}
		probe := c.roamer.probe.Load()
		if probe == nil { // it is set right after the start
			again.Reset(deadAfter / 2)
			continue
		}
		c.access.Lock()
		silent := c.unheard > 0 && time.Since(c.lastHeard) > deadAfter
		if silent {
			c.pool = nil
		}
		active := time.Since(c.lastHeard) < time.Second
		inVain := c.roamer.without.Load() && c.asked == c.gaveUp
		needed := !inVain && (silent || c.wanting() && active)
		looking := !inVain && (needed || c.unheard > 0)
		c.looking = looking
		if needed { // those of the rounds before may still wait in the tunnel's queue
			c.awaited = min(c.awaited+probeRound, 8*probeRound)
		}
		c.access.Unlock()
		if !needed {
			if looking {
				again.Reset(deadAfter / 2)
			}
			continue
		}
		pause := probePause
		if c.roamer.tried.Add(probeRound) > probeMost {
			c.roamer.tried.Store(0)
			c.access.Lock()
			c.gaveUp = c.asked
			c.access.Unlock()
			c.roamer.without.Store(true)
			pause = probeRest
		}
		for range probeRound {
			if (*probe)() != nil {
				break
			}
		}
		select {
		case <-c.ctx.Done():
			return
		case <-time.After(pause):
		}
		again.Reset(deadAfter / 2)
	}
}

func (c *conn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case received := <-c.received:
		return copy(p, received.data), received.from, nil
	case <-c.ctx.Done():
		return 0, nil, net.ErrClosed
	}
}

func (c *conn) Close() error {
	c.cancel()
	return nil
}

func (c *conn) LocalAddr() net.Addr {
	c.access.Lock()
	defer c.access.Unlock()
	return c.socket.LocalAddr()
}

// No deadlines: the tunnels that use it have none.
func (c *conn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (c *conn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (c *conn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }

// serverPorts are the ports WARP takes WireGuard on.
var serverPorts = []uint16{
	500, 854, 859, 864, 878, 880, 890, 891, 894, 903, 908, 928, 934, 939, 942, 943, 945, 946, 955, 968, 987, 988, 1002, 1010,
	1014, 1018, 1070, 1074, 1180, 1387, 1701, 1843, 2371, 2408, 2506, 3138, 3476, 3581, 3854, 4177, 4198, 4233, 4500, 5279,
	5956, 7103, 7152, 7156, 7281, 7559, 8319, 8742, 8854, 8886,
}
