package wireguard

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/interrupt"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/mtusearch"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// MTU discovery. An endpoint's MTU works only when every layer under it carries the tunnel's UDP
// packets: the network, and the detour when there is one (another tunnel, as in WARP in WARP, or a
// proxy). A packet too large for one of them is lost without a word, and connections stall on
// their first full-size packet. So when the endpoint starts, and whenever its path may have changed
// (the network changed, or its connection through the detour was made again because the detour's
// selection changed or the connection was recovered), it sends ICMP echo requests of every size
// from the smallest MTU to the configured one through the tunnel to 1.1.1.1 (2606:4700:4700::1111
// without an IPv4 address), as package mtusearch says: the configured size first, and a binary
// search when it does not get through. Each request goes out as one tunnel UDP packet of that
// size plus the WireGuard headers. The stack's MTU becomes the largest size answered. When
// nothing is answered (a server that drops ICMP, or no route to the target), the MTU stays as
// configured.
//
// A WARP server keeps sending to the old path until the next handshake, which WireGuard starts only
// after hearing nothing for 15 seconds. So when the path changes, the endpoint drops its session
// keys and starts a handshake at once, as WireGuard does when a peer's endpoint changes. A TCP
// connection that began before the MTU was lowered keeps the larger segment size it agreed on: its
// own larger packets are answered with "packet too big", as a router on the path does, but the
// server's are lost in the tunnel, and nothing tells the server. So when the MTU is lowered, the
// TCP connections made through the endpoint before are closed, and apps reconnect.

var (
	mtuProbeTargetIPv4 = netip.MustParseAddr("1.1.1.1")
	mtuProbeTargetIPv6 = netip.MustParseAddr("2606:4700:4700::1111")
)

type mtuProber struct {
	endpoint *Endpoint
	probes   *mtusearch.Prober
	mtu      atomic.Uint32    // of the stack
	tcp      *interrupt.Group // the TCP connections made through the endpoint

	access    sync.Mutex
	cancel    context.CancelFunc
	running   bool
	again     bool // the path changed during a run
	closed    bool
	announced int // the MTU last logged
}

// setupMTUDiscovery makes the prober, unless discovery is off or not possible: it needs the
// user-space stack, whose MTU it changes.
func (w *Endpoint) setupMTUDiscovery() {
	if w.system || !w.mtuDiscovery {
		return
	}
	w.mtuProbe = &mtuProber{endpoint: w, probes: mtusearch.NewProber(), tcp: interrupt.NewGroup()}
	w.mtuProbe.mtu.Store(w.deviceOptions.MTU)
}

// hDialer dials through the endpoint's device.
type hDialer struct {
	*Endpoint
}

func (d hDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) != N.NetworkTCP {
		return d.device.DialContext(ctx, network, destination)
	}
	if !d.system { // the netstack retries SYN for about a minute; give up after the TCP timeout, as a direct dial does
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, C.TCPTimeout)
		defer cancel()
	}
	conn, err := d.device.DialContext(ctx, network, destination)
	if err != nil || d.mtuProbe == nil {
		return conn, err
	}
	return d.mtuProbe.tcp.NewConn(conn, true), nil // closed when discovery lowers the MTU
}

// filter takes the probe replies out of the packets the device received.
func (p *mtuProber) filter(packets []*buf.Buffer) []*buf.Buffer {
	if p == nil {
		return packets
	}
	kept := packets[:0]
	for _, packet := range packets {
		if p.probes.Take(packet.Bytes()) {
			packet.Release()
		} else {
			kept = append(kept, packet)
		}
	}
	return kept
}

// answerTooBig is write behind a router's path MTU check: a packet larger than the MTU is answered with
// "packet too big". Only a connection that began before discovery lowered the MTU sends such packets; the
// stack then sends smaller ones on it.
func (p *mtuProber) answerTooBig(write func(packets []*buf.Buffer)) func(packets []*buf.Buffer) {
	if p == nil {
		return write
	}
	return func(packets []*buf.Buffer) {
		mtu := int(p.mtu.Load())
		var replies []*buf.Buffer
		fitting := packets[:0]
		for _, packet := range packets {
			if packet.Len() <= mtu {
				fitting = append(fitting, packet)
				continue
			}
			headroom := p.endpoint.device.FrontHeadroom()
			source, inet6Source := p.endpoint.device.PortAddresses()
			if header.IPVersion(packet.Bytes()) == header.IPv6Version {
				source = inet6Source
			}
			if reply, built := tun.BuildICMPError(packet.Bytes(), tun.ICMPErrorPacketTooBig, source, uint32(mtu), headroom); built {
				buffer := buf.As(reply)
				buffer.Advance(headroom)
				replies = append(replies, buffer)
			}
			packet.Release()
		}
		if len(fitting) > 0 {
			write(fitting)
		}
		if len(replies) > 0 {
			_ = p.endpoint.device.WriteInboundBuffers(replies)
		}
	}
}

// networkChanged is called when the link listens on another network.
func (w *Endpoint) networkChanged() {
	if w.detour == nil { // its connection is made again by the next packet, and says so
		w.pathChanged()
	}
}

// pathChanged is called when the path to the peer may have changed: the fallback starts again
// from the peer's own address, and MTU discovery runs again.
func (w *Endpoint) pathChanged() {
	if w.fallback.PathChanged() {
		return // the link dials the first address, which calls pathChanged again
	}
	w.mtuProbe.pathChanged()
}

// start runs discovery, stopping a run in progress.
func (p *mtuProber) start() {
	if p == nil {
		return
	}
	p.access.Lock()
	defer p.access.Unlock()
	p.startLocked(false)
}

func (p *mtuProber) startLocked(handshake bool) {
	if p.closed {
		return
	}
	if p.cancel != nil {
		p.cancel()
	}
	ctx, cancel := context.WithCancel(p.endpoint.ctx)
	p.cancel, p.running, p.again = cancel, true, false
	go p.run(ctx, handshake)
}

// pathChanged starts a handshake and runs discovery again: at once, or after the run in progress.
func (p *mtuProber) pathChanged() {
	if p == nil {
		return
	}
	p.access.Lock()
	defer p.access.Unlock()
	if p.running {
		p.again = true
		return
	}
	p.startLocked(true)
}

func (p *mtuProber) stop() {
	if p == nil {
		return
	}
	p.access.Lock()
	defer p.access.Unlock()
	if p.cancel != nil {
		p.cancel()
		p.cancel = nil
	}
	p.running, p.again, p.closed = false, false, true
}

func (p *mtuProber) run(ctx context.Context, handshake bool) {
	p.discover(ctx, handshake)
	p.access.Lock()
	defer p.access.Unlock()
	if ctx.Err() != nil { // stopped, or another run took its place
		return
	}
	p.running = false
	if p.again {
		p.startLocked(true)
	}
}

// renewHandshakes makes a new handshake with each peer, unless one was just made.
func (w *Endpoint) renewHandshakes() {
	if peers := w.hPeers.Load(); peers != nil {
		for _, peer := range peers.peers {
			peer.Renew()
		}
	}
}

func (p *mtuProber) discover(ctx context.Context, handshake bool) {
	w := p.endpoint
	configured := int(w.deviceOptions.MTU)
	source, inet6Source := w.device.PortAddresses()
	target, smallest := mtuProbeTargetIPv4, mtusearch.MinIPv4
	if !source.IsValid() {
		source, target, smallest = inet6Source, mtuProbeTargetIPv6, mtusearch.MinIPv6
	}
	if !source.IsValid() {
		return
	}
	working := mtusearch.Search(ctx, smallest, configured, func(first bool) {
		if handshake && first {
			w.renewHandshakes()
		}
	}, func(ctx context.Context, sizes []int, timeout time.Duration) int {
		return p.probes.Round(ctx, source, target, sizes, timeout, func(packets [][]byte) bool {
			if w.suspended.Load() {
				return false
			}
			w.retryLink()
			unmatched := w.wgDevice.WritePackets(packets)
			buf.ReleaseMulti(unmatched)
			return len(unmatched) == 0
		})
	})
	if ctx.Err() != nil {
		return
	}
	if working == 0 {
		w.logger.Debug("MTU discovery: no answer from ", target, " through the tunnel; the MTU stays ", p.mtu.Load())
		return
	}
	configuration := w.deviceOptions.Configuration
	configuration.MTU = uint32(working)
	if err := w.device.UpdateConfiguration(configuration); err != nil {
		w.logger.Error("MTU discovery: set the MTU: ", err)
		return
	}
	if previous := p.mtu.Swap(uint32(working)); uint32(working) < previous {
		p.tcp.Interrupt(true)
	}
	p.access.Lock()
	same := p.announced == working
	p.announced = working
	p.access.Unlock()
	switch {
	case same:
	case working < configured:
		w.logger.Info("MTU discovery: packets larger than ", working, " do not get through the tunnel; the MTU is ", working, " instead of ", configured)
	default:
		w.logger.Debug("MTU discovery: the configured MTU ", configured, " gets through")
	}
}
