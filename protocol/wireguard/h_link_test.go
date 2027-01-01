package wireguard

import (
	"context"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/hiddify/mtusearch"
	"github.com/sagernet/sing-box/hiddify/peerfallback"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

// hDetour is a detour made of a function.
type hDetour func(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error)

func (d hDetour) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return nil, os.ErrInvalid
}

func (d hDetour) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d(ctx, destination)
}

func hEndpoint(t *testing.T, detour N.Dialer, change func(*option.WireGuardEndpointOptions)) *Endpoint {
	t.Helper()
	ctx, cancel := context.WithCancel(pause.WithDefaultManager(service.ContextWithDefaultRegistry(context.Background())))
	t.Cleanup(cancel)
	options := option.WireGuardEndpointOptions{
		MTU:        1280,
		Address:    []netip.Prefix{netip.MustParsePrefix("10.67.0.2/32")},
		PrivateKey: hKey(t).String(),
		Peers: []option.WireGuardPeer{{
			Address:                     "127.0.0.1",
			Port:                        9,
			PublicKey:                   hKey(t).PublicKey().String(),
			PersistentKeepaliveInterval: 1,
		}},
	}
	if change != nil {
		change(&options)
	}
	ep, err := newEndpoint(ctx, nil, log.NewNOPFactory().NewLogger("wg"), "wg", options)
	require.NoError(t, err)
	if detour != nil {
		ep.udpDialer, ep.outboundDialer = nil, detour
	}
	return ep
}

func hStart(t *testing.T, ep *Endpoint) {
	t.Helper()
	hWithin(t, "the start", func() {
		require.NoError(t, ep.initialize())
		require.NoError(t, ep.start(nil))
		ep.started.Store(true)
	})
	t.Cleanup(func() {
		ep.close()
		ep.device.Close()
	})
}

// hWithin fails when action has not returned in time.
func hWithin(t *testing.T, what string, action func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		action()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal(what, " waits for the detour")
	}
}

// hStalledConn is a detour whose stream stalled: a write blocks until the connection closes.
type hStalledConn struct {
	net.PacketConn
	closeOnce sync.Once
	closed    chan struct{}
	writing   chan struct{}
}

func hNewStalledConn() *hStalledConn {
	return &hStalledConn{closed: make(chan struct{}), writing: make(chan struct{}, 1)}
}

func (c *hStalledConn) WriteTo([]byte, net.Addr) (int, error) {
	select {
	case c.writing <- struct{}{}:
	default:
	}
	<-c.closed
	return 0, net.ErrClosed
}

func (c *hStalledConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *hStalledConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *hStalledConn) LocalAddr() net.Addr { return &net.UDPAddr{} }

// A detour whose stream stalled holds one packet and nothing else: the endpoint starts, answers
// a status read, opens its link again, moves to a fallback address, rests and closes.
func TestH_StalledSendDoesNotHoldTheEndpoint(t *testing.T) {
	wait, interval := peerfallback.Wait, peerfallback.Interval
	peerfallback.Wait, peerfallback.Interval = 300*time.Millisecond, 50*time.Millisecond
	defer func() { peerfallback.Wait, peerfallback.Interval = wait, interval }()
	stalled := make(chan struct{}, 16)
	var dialed sync.Map
	ep := hEndpoint(t, hDetour(func(_ context.Context, destination M.Socksaddr) (net.PacketConn, error) {
		dialed.Store(destination.String(), true)
		conn := hNewStalledConn()
		go func() {
			<-conn.writing
			stalled <- struct{}{}
		}()
		return conn, nil
	}), func(options *option.WireGuardEndpointOptions) {
		options.FallbackAddress = []netip.Addr{netip.MustParseAddr("127.0.0.2")}
	})
	hStart(t, ep)
	select {
	case <-stalled: // the handshake is in the detour, which does not take it
	case <-time.After(5 * time.Second):
		t.Fatal("no handshake was sent")
	}
	hWithin(t, "a status read", func() {
		status, err := ep.IpcGet()
		require.NoError(t, err)
		require.Contains(t, status, "endpoint=127.0.0.")
	})
	hWithin(t, "opening the link again", func() { ep.updateBind(context.Background()) })
	require.Eventually(t, func() bool {
		_, moved := dialed.Load("127.0.0.2:9")
		return moved
	}, 10*time.Second, 20*time.Millisecond, "the fallback did not move")
	hWithin(t, "resting", func() {
		ep.SetKeepIdleConnections(false)
		ep.SetKeepIdleConnections(true)
	})
	hWithin(t, "the close", func() { ep.close() })
}

// A detour that does not answer the dial, nor its cancel, does not keep the endpoint from resting, moving
// or closing.
func TestH_SilentDialDoesNotHoldTheEndpoint(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	dials := make(chan struct{}, 16)
	ep := hEndpoint(t, hDetour(func(context.Context, M.Socksaddr) (net.PacketConn, error) {
		dials <- struct{}{}
		<-release
		return nil, net.ErrClosed
	}), nil)
	hStart(t, ep)
	<-dials
	hWithin(t, "resting", func() { ep.SetKeepIdleConnections(false) })
	ep.SetKeepIdleConnections(true)
	ep.hPeers.Load().peers[0].Restart()
	<-dials
	hWithin(t, "a move", func() { ep.moveTo(ep.hPeers.Load().endpoints[0], M.ParseSocksaddr("127.0.0.2:9")) })
	<-dials
	hWithin(t, "the close", func() { ep.close() })
}

// A connection that is made again is reported, a first one over the other family is not; a dial that
// failed is not repeated by each packet; and a closed dialer dials no more.
func TestH_DetourDialer(t *testing.T) {
	var dials, reconnects atomic.Int32
	var fail atomic.Bool
	dialer := newDetourDialer(hDetour(func(context.Context, M.Socksaddr) (net.PacketConn, error) {
		dials.Add(1)
		if fail.Load() {
			return nil, os.ErrPermission
		}
		return hNewStalledConn(), nil
	}), func() { reconnects.Add(1) })
	v4, v6 := M.ParseSocksaddr("127.0.0.1:9"), M.ParseSocksaddr("[::1]:9")
	dial := func(destination M.Socksaddr) error {
		conn, err := dialer.ListenPacket(context.Background(), destination)
		if err == nil {
			conn.Close()
		}
		return err
	}
	require.False(t, dialer.reconnects(v4))
	require.NoError(t, dial(v4))
	require.NoError(t, dial(v6))
	require.True(t, dialer.reconnects(v4))
	time.Sleep(20 * time.Millisecond)
	require.Zero(t, reconnects.Load())
	require.NoError(t, dial(v4))
	require.Eventually(t, func() bool { return reconnects.Load() == 1 }, time.Second, time.Millisecond)

	fail.Store(true)
	before := dials.Load()
	for range 5 {
		require.ErrorIs(t, dial(v4), os.ErrPermission)
	}
	require.EqualValues(t, 1, dials.Load()-before)
	fail.Store(false)
	dialer.abort() // a move does not wait for the second to pass
	require.NoError(t, dial(v4))

	dialer.close()
	require.ErrorIs(t, dial(v4), net.ErrClosed)
}

// A fallback address gets one handshake after the move, over a connection made for it, with packets
// waiting and the connection reported as made again. It got two within milliseconds: a peer refuses the
// second, and its answer to the first was no longer awaited (hiddify-app#3039).
func TestH_MoveMakesOneHandshake(t *testing.T) {
	for range 10 {
		peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		ep := hEndpoint(t, hDetour(func(context.Context, M.Socksaddr) (net.PacketConn, error) {
			return net.ListenPacket("udp4", "127.0.0.1:0")
		}), nil)
		hStart(t, ep)
		require.Eventually(t, func() bool { return ep.detour.reconnects(M.ParseSocksaddr("127.0.0.1:9")) }, 3*time.Second, time.Millisecond)

		require.True(t, ep.moveTo(ep.hPeers.Load().endpoints[0], M.SocksaddrFromNet(peer.LocalAddr())))
		require.NoError(t, peer.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
		buffer, count := make([]byte, 2048), 0
		for {
			n, _, readErr := peer.ReadFrom(buffer)
			if readErr != nil {
				break
			}
			if n == 148 && buffer[0] == 1 {
				count++
			}
		}
		peer.Close()
		ep.close()
		require.Equal(t, 1, count)
	}
}

// The link's sockets could not be opened (no usable interface yet, or the port is taken): the box starts,
// and the next connection or network change opens them. Nothing tried again, so the tunnel stayed dead.
func TestH_LinkOpensAgainAfterItFailed(t *testing.T) {
	for name, retry := range map[string]func(ep *Endpoint){
		"network change": func(ep *Endpoint) { ep.updateBind(context.Background()) },
		"connection":     func(ep *Endpoint) { ep.retryLink() },
	} {
		t.Run(name, func(t *testing.T) {
			taken4, err := net.ListenPacket("udp4", "0.0.0.0:0")
			require.NoError(t, err)
			port := uint16(taken4.LocalAddr().(*net.UDPAddr).Port)
			taken6, err := net.ListenUDP("udp6", &net.UDPAddr{Port: int(port)})
			if err != nil {
				taken6 = nil
			}
			ep := hEndpoint(t, nil, func(options *option.WireGuardEndpointOptions) { options.ListenPort = port })
			hStart(t, ep)
			require.True(t, ep.linkFailed())
			taken4.Close()
			if taken6 != nil {
				taken6.Close()
			}
			require.Eventually(t, func() bool {
				retry(ep)
				return !ep.linkFailed()
			}, 3*time.Second, 50*time.Millisecond, "the link stays closed")
			conn, err := net.ListenPacket("udp4", "0.0.0.0:"+M.SocksaddrFromNet(taken4.LocalAddr()).AddrPort().String()[len("0.0.0.0:"):])
			if err == nil {
				conn.Close()
				t.Fatal("the port is not in use")
			}
		})
	}
}

// Another program has the listen port, on IPv4 only. The endpoint listened on IPv6 alone and nothing told it, so
// peers that come over IPv4 reached the other program.
func TestH_LinkTellsThatItsPortIsTaken(t *testing.T) {
	taken, err := net.ListenPacket("udp4", "0.0.0.0:0")
	require.NoError(t, err)
	defer taken.Close()
	port := uint16(taken.LocalAddr().(*net.UDPAddr).Port)
	ep := hEndpoint(t, nil, func(options *option.WireGuardEndpointOptions) { options.ListenPort = port })
	hStart(t, ep)
	require.True(t, ep.linkFailed(), "it listens without IPv4")
	taken.Close()
	require.Eventually(t, func() bool {
		ep.retryLink()
		return !ep.linkFailed()
	}, 3*time.Second, 50*time.Millisecond, "the link stays closed")
}

// The endpoint starts once and never after its close.
func TestH_EndpointStartsOnceAndNotAfterClose(t *testing.T) {
	ep := hEndpoint(t, nil, nil)
	require.NoError(t, ep.initialize())
	require.NoError(t, ep.close())
	require.ErrorIs(t, ep.start(nil), os.ErrClosed)
	ep.device.Close()
	require.NoError(t, htest.Start(hEndpoint(t, nil, nil), adapter.StartStateInitialize))
}

// A packet larger than the lowered MTU is answered with "packet too big" instead of being sent, and probe
// replies do not reach the stack.
func TestH_MTUDiscoveryPackets(t *testing.T) {
	ep := hEndpoint(t, nil, nil)
	hStart(t, ep)
	ep.mtuProbe.mtu.Store(1200)
	var sent []int
	write := ep.mtuProbe.answerTooBig(func(packets []*buf.Buffer) {
		for _, packet := range packets {
			sent = append(sent, packet.Len())
		}
		buf.ReleaseMulti(packets)
	})
	packet := func(size int) *buf.Buffer {
		return buf.As(mtusearch.EchoRequest(netip.MustParseAddr("10.67.0.2"), netip.MustParseAddr("1.1.1.1"), 1, 1, size))
	}
	write([]*buf.Buffer{packet(1280), packet(1200), packet(1201), packet(100)})
	require.Equal(t, []int{1200, 100}, sent)
	require.Len(t, ep.mtuProbe.filter([]*buf.Buffer{packet(100)}), 1)
	require.Nil(t, hEndpoint(t, nil, func(options *option.WireGuardEndpointOptions) { options.MTUDiscovery = new(bool) }).mtuProbe)
}

// The options that make noise reach the peer: the fake packets come first, and only the handshake has the
// reserved bytes.
func TestH_EndpointNoise(t *testing.T) {
	peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer peer.Close()
	ep := hEndpoint(t, nil, func(options *option.WireGuardEndpointOptions) {
		options.Peers[0].Port = M.SocksaddrFromNet(peer.LocalAddr()).Port
		options.Peers[0].Reserved = []uint8{7, 8, 9}
		options.Noise.FakePacket.Mode = "xray-random"
		options.Noise.FakePacket.Enabled = true
	})
	hStart(t, ep)
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(5*time.Second)))
	buffer := make([]byte, 2048)
	for i := range 6 {
		n, _, err := peer.ReadFrom(buffer)
		require.NoError(t, err)
		if i < 5 {
			require.LessOrEqual(t, n, 10)
			continue
		}
		require.Equal(t, 148, n)
		require.Equal(t, []byte{1, 7, 8, 9}, buffer[:4])
	}
}
