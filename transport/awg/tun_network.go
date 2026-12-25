package awg

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"

	awgTun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/devicelife"
	_ "github.com/sagernet/sing-box/hiddify/h2window/tunroom" //H: shares the memory
	"github.com/sagernet/sing-box/hiddify/mtusearch"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// networkTun is the user-space tunnel: the stack of the WireGuard endpoint (sing-tun's Go), whose packets
// the device reads. It was amneziawg-go's netstack on gVisor, which had no way in for the connections of a
// server's peers, and whose windows did not share the memory with the other protocols.
type networkTun struct {
	stack        *tun.Go
	memoryTun    *tun.MemoryTun
	mtu          int // the configured one; the stack's may be lower, see h_path.go
	inet4Address netip.Addr
	inet6Address netip.Addr
	outgoing     chan *buf.Buffer // packets the device has yet to read
	probes       *mtusearch.Prober
	events       chan awgTun.Event
	closed       chan struct{}
	closeOnce    sync.Once
	life         devicelife.Life
}

// outgoingPackets is how many packets wait for the device, besides those in the stack's own queue.
const outgoingPackets = 128

func newNetworkTun(ctx context.Context, logger logger.ContextLogger, opts DeviceOpts) (*networkTun, error) {
	t := &networkTun{
		mtu:      int(opts.MTU),
		outgoing: make(chan *buf.Buffer, outgoingPackets),
		probes:   mtusearch.NewProber(),
		events:   make(chan awgTun.Event, 1),
		closed:   make(chan struct{}),
	}
	for _, prefix := range opts.Address {
		if address := prefix.Addr(); address.Is4() && !t.inet4Address.IsValid() {
			t.inet4Address = address
		} else if address.Is6() && !t.inet6Address.IsValid() {
			t.inet6Address = address
		}
	}
	t.memoryTun = tun.NewMemoryTun(tun.MemoryTunOptions{MTU: t.mtu, Outbound: t.send})
	options := tun.StackOptions{
		Context:    ctx,
		Tun:        t.memoryTun,
		TunOptions: tun.Options{MTU: opts.MTU},
		Logger:     logger,
	}
	if opts.Server != nil {
		server := opts.Server()
		options.Handler = server.Handler
		options.UDPTimeout = C.UDPTimeout
		options.ICMPTimeout = C.ICMPTimeout
		options.InterfaceFinder = server.InterfaceFinder
		options.MemoryPressure = server.MemoryPressure
	}
	stack, err := tun.NewGo(options)
	if err != nil {
		t.memoryTun.Close()
		return nil, err
	}
	t.stack = stack
	return t, nil
}

func (t *networkTun) Start() error {
	if err := t.life.BeginStart(); err != nil { // once, and never after Close, see devicelife
		return err
	}
	defer t.life.EndStart()
	if err := t.stack.Start(); err != nil {
		return err
	}
	t.events <- awgTun.EventUp
	return nil
}

func (t *networkTun) Close() error {
	t.life.BeginClose() // waits for a start under way, and no start runs after it
	defer t.life.EndClose()
	var err error
	t.closeOnce.Do(func() {
		close(t.events)
		close(t.closed)
		err = E.Errors(t.stack.Close(), t.memoryTun.Close())
	})
	return err
}

func (t *networkTun) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	bind, err := t.bindAddress(destination)
	if err != nil {
		return nil, err
	}
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		// the stack retries SYN for about a minute; give up after the TCP timeout, as a direct dial does
		ctx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
		defer cancel()
		conn, err := t.stack.DialTCP(ctx, bind, destination.AddrPort())
		if err != nil {
			return nil, err
		}
		return conn, nil
	case N.NetworkUDP:
		conn, err := t.stack.DialUDP(netip.AddrPortFrom(bind, 0), destination.AddrPort())
		if err != nil {
			return nil, err
		}
		return conn, nil
	default:
		return nil, E.Extend(N.ErrUnknownNetwork, network)
	}
}

func (t *networkTun) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	bind, err := t.bindAddress(destination)
	if err != nil {
		return nil, err
	}
	conn, err := t.stack.ListenUDP(netip.AddrPortFrom(bind, 0))
	if err != nil {
		return nil, err
	}
	return conn, nil
}

func (t *networkTun) bindAddress(destination M.Socksaddr) (netip.Addr, error) {
	if destination.IsIPv4() {
		if !t.inet4Address.IsValid() {
			return netip.Addr{}, E.New("missing IPv4 local address")
		}
		return t.inet4Address, nil
	}
	if !t.inet6Address.IsValid() {
		return netip.Addr{}, E.New("missing IPv6 local address")
	}
	return t.inet6Address, nil
}

// send hands the stack's packets to the device. It waits while the device is busy, so that the stack holds
// its connections back.
func (t *networkTun) send(packets []*buf.Buffer) {
	for i, packet := range packets {
		if t.answerTooBig(packet.Bytes()) {
			packet.Release()
			continue
		}
		select {
		case t.outgoing <- packet:
		case <-t.closed:
			buf.ReleaseMulti(packets[i:])
			return
		}
	}
}

// answerTooBig answers a packet larger than the MTU with "packet too big", as a router on the path does, and
// reports that it did: see the function of this name in transport/wireguard.
func (t *networkTun) answerTooBig(packet []byte) bool {
	mtu := t.memoryTun.MTU()
	if len(packet) <= mtu {
		return false
	}
	source := t.inet4Address
	if header.IPVersion(packet) == header.IPv6Version {
		source = t.inet6Address
	}
	if reply, built := tun.BuildICMPError(packet, tun.ICMPErrorPacketTooBig, source, uint32(mtu), 0); built {
		t.memoryTun.WritePackets([][]byte{reply})
	}
	return true
}

// sendProbes sends packets of MTU discovery past the stack, and reports whether they were taken.
func (t *networkTun) sendProbes(packets [][]byte) bool {
	for _, packet := range packets {
		select {
		case t.outgoing <- buf.As(packet):
		case <-t.closed:
			return false
		}
	}
	return true
}

func (t *networkTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case packet := <-t.outgoing:
		sizes[0] = copy(bufs[0][offset:], packet.Bytes())
		packet.Release()
		return 1, nil
	case <-t.closed:
		return 0, os.ErrClosed
	}
}

func (t *networkTun) Write(bufs [][]byte, offset int) (int, error) {
	count := len(bufs)
	bufs = t.probes.Filter(bufs, offset)
	packets := make([][]byte, 0, len(bufs))
	for _, packet := range bufs {
		packets = append(packets, packet[offset:])
	}
	if _, err := t.memoryTun.WritePackets(packets); err != nil {
		return 0, err
	}
	return count, nil
}

func (t *networkTun) File() *os.File { return nil }

func (t *networkTun) MTU() (int, error) { return t.mtu, nil }

func (t *networkTun) Name() (string, error) { return "sing-box", nil }

func (t *networkTun) Events() <-chan awgTun.Event { return t.events }

func (t *networkTun) BatchSize() int { return 1 }
