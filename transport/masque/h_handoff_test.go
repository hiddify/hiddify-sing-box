package masque

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/masque/connectip"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// hSources records the source of each packet a server reads.
type hSources struct {
	net.PacketConn
	access  sync.Mutex
	sources []string
}

func (s *hSources) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := s.PacketConn.ReadFrom(p)
	if err == nil {
		s.access.Lock()
		s.sources = append(s.sources, addr.String())
		s.access.Unlock()
	}
	return n, addr, err
}

// since is the sources of the packets read after the first count.
func (s *hSources) since(count int) []string {
	s.access.Lock()
	defer s.access.Unlock()
	return append([]string(nil), s.sources[count:]...)
}

func (s *hSources) count() int {
	s.access.Lock()
	defer s.access.Unlock()
	return len(s.sources)
}

// hHandoffServer is a local MASQUE server over HTTP/3 that accepts CONNECT-IP and answers the
// DNS queries of the tunnel, as a resolver behind it would.
func hHandoffServer(t *testing.T) (*net.UDPAddr, *hSources) {
	t.Helper()
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	sources := &hSources{PacketConn: udpConn}
	listener, err := quic.ListenEarly(sources, &tls.Config{
		Certificates: []tls.Certificate{hServerCertificate(t)},
		NextProtos:   []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	server := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := (&connectip.Proxy{}).Proxy(w, nil)
			if err != nil {
				return
			}
			conn.SetAllowAnyRoute(true)
			w.(http.Flusher).Flush() // the answer goes now, not when the handler returns
			defer conn.Close()
			buffer := make([]byte, 2048)
			for {
				n, err := conn.ReadPacket(buffer)
				if err != nil {
					return
				}
				packet := buffer[:n]
				if packet[0]>>4 == 4 && packet[9] == 17 && binary.BigEndian.Uint16(packet[22:]) == 53 {
					_, _ = conn.WritePacket(hAnswer(packet))
				}
			}
		}),
	}
	go server.ServeListener(listener)
	t.Cleanup(func() {
		server.Close()
		listener.Close()
		udpConn.Close()
	})
	return udpConn.LocalAddr().(*net.UDPAddr), sources
}

// hDetour is a detour that carries UDP: each packet connection is a socket of its own, so the
// server sees another source than the tunnel's dialer.
type hDetour struct {
	N.Dialer
	access sync.Mutex
	locals []string
	conns  []net.PacketConn
	dials  atomic.Int32
	marked atomic.Bool // the dial says it carries a tunnel's QUIC
}

func (d *hDetour) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.dials.Add(1)
	d.marked.Store(adapter.IsTunnelQUIC(ctx))
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	d.access.Lock()
	d.locals = append(d.locals, conn.LocalAddr().String())
	d.conns = append(d.conns, conn)
	d.access.Unlock()
	return conn, nil
}

// hDropDialer is a dialer whose packets never leave: a line where UDP is blocked.
type hDropDialer struct {
	N.Dialer
	opened atomic.Int32
}

func (d *hDropDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.opened.Add(1)
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	return &hDropConn{PacketConn: conn}, nil
}

type hDropConn struct{ net.PacketConn }

func (c *hDropConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }

// hHandoffTunnel is a tunnel to endpoint whose HTTP/3 handshake goes through detour and then
// moves to dialer.
func hHandoffTunnel(t *testing.T, endpoint net.Addr, dialer N.Dialer, detour N.Dialer, handoff HandoffOptions) *Tunnel {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	handoff.DetourName = "test-detour"
	if handoff.Detour == nil {
		handoff.Detour = func(context.Context) (N.Dialer, error) { return detour, nil }
	}
	return &Tunnel{
		ctx:    ctx,
		cancel: cancel,
		logger: log.NewNOPFactory().Logger(),
		options: TunnelOptions{
			Dialer:    dialer,
			Address:   []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
			Endpoint:  endpoint,
			TLSConfig: hClientTLS(t),
			Mode:      ModeHTTP3,
			Handoff:   handoff,
		},
		failures: make(map[bool]int),
	}
}

// hExchange sends a DNS query through conn and waits for its answer.
func hExchange(t *testing.T, conn *connectip.Conn) {
	t.Helper()
	resolver := DefaultDataCheckResolvers[0]
	source := netip.MustParseAddr("172.16.0.2")
	_, err := conn.WritePacket(buildDNSProbe(source, resolver, 50001, 0x4242))
	require.NoError(t, err)
	done := make(chan bool, 1)
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, err := conn.ReadPacket(buffer)
			if err != nil {
				done <- false
				return
			}
			if isDNSProbeAnswer(buffer[:n], []netip.Addr{resolver}, 50001, 0x4242) {
				done <- true
				return
			}
		}
	}()
	select {
	case answered := <-done:
		require.True(t, answered)
	case <-time.After(5 * time.Second):
		t.Fatal("no answer through the tunnel")
	}
}

// The handshake and CONNECT-IP go through the detour, then the same QUIC connection moves to a
// socket of the tunnel's dialer: the server sees the detour's address first and the dialer's
// after, the detour's socket is closed, and the tunnel carries packets over the new path.
func TestH_HandoffMovesConnection(t *testing.T) {
	endpoint, sources := hHandoffServer(t)
	detour := &hDetour{}
	tunnel := hHandoffTunnel(t, endpoint, N.SystemDialer, detour, HandoffOptions{Timeout: 5 * time.Second, Try: time.Second, Settle: 500 * time.Millisecond})
	conn, _, err := tunnel.connectLeg(tunnel.ctx, false)
	require.NoError(t, err)
	defer conn.close()
	require.EqualValues(t, 1, detour.dials.Load())
	require.True(t, detour.marked.Load(), "a detour that refuses browsers' QUIC would refuse the handshake")
	detourAddress := detour.locals[0]
	all := sources.since(0)
	require.Equal(t, detourAddress, all[0], "the handshake came through the detour")
	var direct string
	for _, source := range all {
		if source != detourAddress {
			direct = source
		}
	}
	require.NotEmpty(t, direct, "nothing came from the tunnel's dialer")

	// the detour is let go of: its socket is closed
	_, err = detour.conns[0].WriteTo([]byte{1}, endpoint)
	require.ErrorIs(t, err, net.ErrClosed)

	before := sources.count()
	hExchange(t, conn.ipConn)
	after := sources.since(before)
	require.NotEmpty(t, after)
	for _, source := range after {
		require.Equal(t, direct, source, "a packet after the move came from elsewhere")
	}
}

// The data check runs on the moved connection, through this line.
func TestH_HandoffThenDataCheck(t *testing.T) {
	endpoint, _ := hHandoffServer(t)
	tunnel := hHandoffTunnel(t, endpoint, N.SystemDialer, &hDetour{}, HandoffOptions{Timeout: 5 * time.Second, Try: time.Second, Settle: -1})
	tunnel.options.DataCheck = DataCheckOptions{Enabled: true, Timeout: 5 * time.Second, Answers: 2, Resend: 300 * time.Millisecond}
	conn, _, err := tunnel.connectLeg(tunnel.ctx, false)
	require.NoError(t, err)
	conn.close()
}

// When this line carries no UDP, no new path answers: each socket gets Try, then another one is
// opened, and the connect fails after Timeout with the reason; the tunnel does not stay on the
// detour.
func TestH_HandoffFailsWhenLineIsBlocked(t *testing.T) {
	endpoint, _ := hHandoffServer(t)
	dialer := &hDropDialer{}
	detour := &hDetour{}
	tunnel := hHandoffTunnel(t, endpoint, dialer, detour, HandoffOptions{Timeout: 2 * time.Second, Try: 500 * time.Millisecond, Settle: -1})
	start := time.Now()
	conn, _, err := tunnel.connectLeg(tunnel.ctx, false)
	require.Nil(t, conn)
	require.ErrorContains(t, err, "MASQUE handoff")
	require.ErrorContains(t, err, "answered in 2s")
	require.Less(t, time.Since(start), 6*time.Second)
	require.GreaterOrEqual(t, dialer.opened.Load(), int32(3), "a socket that got no answer was not replaced")
	// the detour's socket was closed with the failed connection
	_, err = detour.conns[0].WriteTo([]byte{1}, endpoint)
	require.ErrorIs(t, err, net.ErrClosed)
}

// A detour that cannot be had (a tag no outbound has) fails the connect with its reason.
func TestH_HandoffDetourMissing(t *testing.T) {
	endpoint, _ := hHandoffServer(t)
	tunnel := hHandoffTunnel(t, endpoint, N.SystemDialer, nil, HandoffOptions{Detour: func(context.Context) (N.Dialer, error) {
		return nil, errors.New(`outbound "abroad" not found`)
	}})
	_, _, err := tunnel.connectLeg(tunnel.ctx, false)
	require.ErrorContains(t, err, "MASQUE handoff")
	require.ErrorContains(t, err, `outbound "abroad" not found`)
}

// The handshake through the detour has HandshakeTimeout: a detour that carries nothing fails the
// connect then.
func TestH_HandoffHandshakeTimeout(t *testing.T) {
	endpoint, _ := hHandoffServer(t)
	tunnel := hHandoffTunnel(t, endpoint, N.SystemDialer, &hDropDialer{}, HandoffOptions{HandshakeTimeout: time.Second})
	start := time.Now()
	_, _, err := tunnel.connectLeg(tunnel.ctx, false)
	require.ErrorContains(t, err, "handshake through test-detour")
	require.ErrorContains(t, err, "no HTTP/3 connection in 1s")
	require.Less(t, time.Since(start), 4*time.Second)
}

// HTTP/2 never hands off: TCP cannot move, so the leg goes through the dialer as before.
func TestH_HandoffNotOverHTTP2(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{true: "open"}}
	connectTunnel = legs.connect
	t.Cleanup(func() { connectTunnel = ConnectTunnel })
	detour := &hDetour{}
	tunnel := hHandoffTunnel(t, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 443}, N.SystemDialer, detour, HandoffOptions{})
	conn, _, err := tunnel.connectLeg(tunnel.ctx, true)
	require.NoError(t, err)
	conn.close()
	require.Zero(t, detour.dials.Load())
}

func TestH_HandoffDefaults(t *testing.T) {
	require.False(t, HandoffOptions{}.Enabled())
	options := HandoffOptions{Detour: func(context.Context) (N.Dialer, error) { return nil, nil }}.withDefaults()
	require.True(t, options.Enabled())
	require.Equal(t, DefaultHandoffHandshakeTimeout, options.HandshakeTimeout)
	require.Equal(t, DefaultHandoffTimeout, options.Timeout)
	require.Equal(t, DefaultHandoffTry, options.Try)
	require.Equal(t, DefaultHandoffSettle, options.Settle)
	require.Equal(t, time.Duration(-1), HandoffOptions{Settle: -1}.withDefaults().Settle)
}

// The padded query of the move is as long as asked, and still a query its answer matches.
func TestH_PaddedDNSProbe(t *testing.T) {
	source, resolver := netip.MustParseAddr("172.16.0.2"), netip.MustParseAddr("9.9.9.9")
	for _, size := range []int{handoffPadMin, 1100, handoffPadMax} {
		packet := buildPaddedDNSProbe(source, resolver, 50000, 0x1234, size)
		require.Len(t, packet, size)
		_, _, udp := hSplitProbe(t, packet)
		require.Equal(t, uint16(1), binary.BigEndian.Uint16(udp[8+10:]), "one additional record")
		require.True(t, isDNSProbeAnswer(hAnswer(packet), []netip.Addr{resolver}, 50000, 0x1234))
	}
	require.Equal(t, buildDNSProbe(source, resolver, 50000, 0x1234)[20:], buildPaddedDNSProbe(source, resolver, 50000, 0x1234, 40)[20:], "too small for the padding")
}
