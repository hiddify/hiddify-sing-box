package awg

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/hiddify/mtusearch"
	"github.com/sagernet/sing-box/hiddify/peerfallback"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

// The path of the tunnel, as in the WireGuard transport (transport/wireguard/h_mtu_discovery.go and
// h_peer_fallback.go):
//   - MTU discovery: when the device starts, and whenever its connection is made again, ICMP echo
//     requests of every size up to the MTU go through the tunnel to 1.1.1.1 (2606:4700:4700::1111
//     without an IPv4 address), and the stack's MTU becomes the largest size answered (package
//     mtusearch, which also makes the requests, past the stack). When the MTU ends lower, the TCP connections made through the device are closed, so apps
//     reconnect with packets that fit. It needs the user-space stack, not useIntegratedTun.
//   - Fallback addresses: the only peer's other addresses, tried in turn when the one in use does
//     not answer (package peerfallback). A move sets the peer's endpoint, makes the bind connect
//     again, to the new address, and starts a handshake there at once. A peer given by a domain
//     gets every address it resolves to, once it is resolved (SetPeerEndpoint): an AAAA record
//     the network cannot reach no longer stops the tunnel (hiddify-app#2499). A send that fails
//     counts as sent, as the device counts only the bytes that went out: a network without IPv6
//     fails every send to an IPv6 peer, and the fallback never left it.
//
// Each time the bind connects again after the first, the path may have changed: the fallback
// starts again from the peer's own address, and discovery runs again.

var (
	mtuProbeTargetIPv4 = netip.MustParseAddr("1.1.1.1")
	mtuProbeTargetIPv6 = netip.MustParseAddr("2606:4700:4700::1111")
)

// firstAnswerWait is how long each of the only peer's addresses has to answer the first time they are
// gone through: the first handshake and its two quick retries, see h_handshake.go.
const firstAnswerWait = 5 * time.Second

type devicePath struct {
	ctx       context.Context
	logger    logger.ContextLogger
	opts      DeviceOpts
	stack     *networkTun // nil: no discovery
	tcp       *interrupt.Group
	fallback  atomic.Pointer[peerfallback.Fallback] // replaced when a domain peer is resolved
	device    *Device
	bind      *bind_adapter         // nil: no fallback
	publicKey device.NoisePublicKey // of the only peer

	access  sync.Mutex
	cancel  context.CancelFunc
	running bool
	again   bool

	handshakeAccess sync.Mutex // see h_handshake.go
	handshakeOn     uint64     // the connection the session keys were last renewed on
	hurried         uint64     // the connection whose first handshake is watched, see hurryLocked
}

func newDevicePath(ctx context.Context, logger logger.ContextLogger, opts DeviceOpts) *devicePath {
	return &devicePath{ctx: ctx, logger: logger, opts: opts, tcp: interrupt.NewGroup()}
}

// useTun gives the path the device's tunnel, which is made when the device starts: discovery
// needs the user-space stack.
func (p *devicePath) useTun(tun tunAdapter) {
	if networkTun, isNetwork := tun.(*networkTun); isNetwork && p.opts.MTUDiscovery {
		p.stack = networkTun
	}
}

// start begins the fallback and the first discovery, once the device is up.
func (p *devicePath) start(d *Device) {
	p.device = d
	p.publicKey, _ = peerPublicKey(d.ipcConfig)
	if bind, isBind := d.bind.(*bind_adapter); isBind {
		p.bind = bind
		bind.mutex.Lock()
		bind.onReopen = p.pathChanged
		peer := bind.peer
		bind.mutex.Unlock()
		if peer.IsValid() && len(p.opts.Fallback) > 0 {
			p.setAddresses(append([]netip.AddrPort{peer}, p.opts.Fallback...))
		}
	}
	// a peer still to be resolved is no path yet: the discovery starts when the bind connects to it. Its
	// requests asked for handshakes with no address to go to, which held back the first real one
	if p.stack != nil && !p.opts.PeerPending {
		p.access.Lock()
		p.startLocked(false)
		p.access.Unlock()
	}
}

// setAddresses makes addresses the only peer's, in the order they are tried; the first is in use
// already. Fewer than two stop the fallback.
func (p *devicePath) setAddresses(addresses []netip.AddrPort) {
	var fallback *peerfallback.Fallback
	if p.bind != nil && p.publicKey != (device.NoisePublicKey{}) {
		fallback = peerfallback.New(peerfallback.Options{
			Logger:    p.logger,
			Addresses: addresses,
			Status:    p.status,
			FirstWait: firstAnswerWait,
			Move: func(address netip.AddrPort) bool {
				if err := p.connectTo(address); err != nil {
					p.logger.Error("connect to ", address, ": ", err)
				}
				return true
			},
		})
	}
	p.fallback.Swap(fallback).Close()
	fallback.Start(p.ctx)
}

func (p *devicePath) close() {
	p.fallback.Swap(nil).Close()
	p.access.Lock()
	defer p.access.Unlock()
	if p.cancel != nil {
		p.cancel()
		p.cancel = nil
	}
	p.running, p.again = false, false
}

// track keeps a TCP connection made through the device, to close it when the MTU is lowered.
func (p *devicePath) track(network string, conn net.Conn, err error) (net.Conn, error) {
	if p == nil || p.stack == nil || err != nil || N.NetworkName(network) != N.NetworkTCP {
		return conn, err
	}
	return p.tcp.NewConn(conn, true), nil
}

// pathChanged is called each time the bind connects again after the first.
func (p *devicePath) pathChanged() {
	if p.fallback.Load().PathChanged() {
		return // the bind connects to the first address, which calls pathChanged again
	}
	if p.stack == nil {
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

func (p *devicePath) startLocked(handshake bool) {
	if p.cancel != nil {
		p.cancel()
	}
	ctx, cancel := context.WithCancel(p.ctx)
	p.cancel, p.running, p.again = cancel, true, false
	go func() {
		p.discover(ctx, handshake)
		p.access.Lock()
		defer p.access.Unlock()
		p.running = false
		if p.again && ctx.Err() == nil {
			p.startLocked(true)
		}
	}()
}

func (p *devicePath) discover(ctx context.Context, handshake bool) {
	configured := int(p.opts.MTU)
	source, target, smallest := p.stack.inet4Address, mtuProbeTargetIPv4, mtusearch.MinIPv4
	if !source.IsValid() {
		source, target, smallest = p.stack.inet6Address, mtuProbeTargetIPv6, mtusearch.MinIPv6
	}
	if !source.IsValid() {
		return
	}
	working := mtusearch.Search(ctx, smallest, configured, func(first bool) {
		if handshake {
			p.startHandshake(first)
		}
	}, func(ctx context.Context, sizes []int, timeout time.Duration) int {
		return p.stack.probes.Round(ctx, source, target, sizes, timeout, p.stack.sendProbes)
	})
	if ctx.Err() != nil {
		return
	}
	if working == 0 {
		p.logger.Debug("MTU discovery: no answer from ", target, " through the tunnel; the MTU stays ", p.stack.memoryTun.MTU())
		return
	}
	lowered := working < p.stack.memoryTun.MTU()
	p.stack.memoryTun.UpdateMTU(working)
	if lowered {
		p.tcp.Interrupt(true)
	}
	if working < configured {
		p.logger.Info("MTU discovery: packets larger than ", working, " do not get through the tunnel; the MTU is ", working, " instead of ", configured)
	} else {
		p.logger.Debug("MTU discovery: the configured MTU ", configured, " gets through")
	}
}

func (p *devicePath) status() (time.Time, uint64) {
	state, err := p.device.IpcGet()
	if err != nil {
		return time.Time{}, 0
	}
	handshake, tx := peerfallback.ParseStatus(state)
	if p.bind != nil {
		tx += p.bind.failedTx.Load() // the device counts only what went out
	}
	return handshake, tx
}

// peerPublicKey is the public key of the only peer in a UAPI configuration.
func peerPublicKey(ipcConfig string) (device.NoisePublicKey, bool) {
	var (
		key   device.NoisePublicKey
		count int
	)
	for _, line := range strings.Split(ipcConfig, "\n") {
		if value, found := strings.CutPrefix(line, "public_key="); found {
			count++
			if decoded, err := hex.DecodeString(value); err == nil && len(decoded) == len(key) {
				copy(key[:], decoded)
			} else if decoded, err := base64.StdEncoding.DecodeString(value); err == nil && len(decoded) == len(key) {
				copy(key[:], decoded)
			}
		}
	}
	return key, count == 1 && key != device.NoisePublicKey{}
}

// setPeer makes the bind connect to address the next time it opens.
func (b *bind_adapter) setPeer(address netip.AddrPort) {
	b.mutex.Lock()
	defer b.mutex.Unlock()
	b.peer = address
	b.pending = false
}

// noteFailedSend counts the bytes of a send that failed, as the device does not (see status).
func (b *bind_adapter) noteFailedSend(bufs [][]byte) {
	for _, buf := range bufs {
		b.failedTx.Add(uint64(len(buf)))
	}
}

// noteOpen counts the bind's opens; each after the first reports a possible path change.
func (b *bind_adapter) noteOpen() {
	b.opens++
	b.noteConnection()
	if b.opens > 1 && b.onReopen != nil {
		go b.onReopen()
	}
}
