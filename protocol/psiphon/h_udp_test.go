package psiphon

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

// hFakeUDPGW stands in for the tunnel's udpgw channel: each dial is a flow whose far end answers
// every datagram with "reply:" and the datagram.
type hFakeUDPGW struct {
	mu    sync.Mutex
	dials []string
	ends  []net.Conn // the far end of each flow
}

func (g *hFakeUDPGW) dial(address string) (net.Conn, error) {
	local, remote := net.Pipe()
	g.mu.Lock()
	g.dials = append(g.dials, address)
	g.ends = append(g.ends, remote)
	g.mu.Unlock()
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, err := remote.Read(buffer)
			if err != nil {
				return
			}
			if _, err = remote.Write(append([]byte("reply:"), buffer[:n]...)); err != nil {
				return
			}
		}
	}()
	return local, nil
}

func (g *hFakeUDPGW) dialed() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.dials...)
}

func hReadFrom(t *testing.T, conn net.PacketConn) (string, netip.AddrPort, error) {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	buffer := make([]byte, 2048)
	n, addr, err := conn.ReadFrom(buffer)
	if err != nil {
		return "", netip.AddrPort{}, err
	}
	return string(buffer[:n]), addr.(*net.UDPAddr).AddrPort(), nil
}

// UDP was refused by the outbound ("UDP is not supported by psiphon outbound", hiddify-app#2731):
// it now goes through the tunnel's udpgw channel, except QUIC.
func TestH_OutboundCarriesUDP(t *testing.T) {
	h := newTestOutbound(t, option.PsiphonOutboundOptions{})
	conn, err := h.ListenPacket(context.Background(), M.ParseSocksaddr("198.51.100.7:3478"))
	require.NoError(t, err)
	defer conn.Close()
	// no controller in this test: the flow is opened on the first datagram, and fails here
	_, err = conn.WriteTo([]byte("stun"), &net.UDPAddr{IP: net.IPv4(198, 51, 100, 7), Port: 3478})
	require.ErrorContains(t, err, "controller not initialized")

	_, err = h.ListenPacket(context.Background(), M.ParseSocksaddr("198.51.100.7:443"))
	require.ErrorIs(t, err, errQUIC)
	_, err = h.DialContext(context.Background(), N.NetworkUDP, M.ParseSocksaddr("198.51.100.7:443"))
	require.ErrorIs(t, err, errQUIC)
}

// One packet connection writes to several destinations (STUN, a game's servers): each gets a flow
// of its own, kept for the next datagrams, and replies come back from their own address.
func TestH_UDPGWPacketConnFlowPerDestination(t *testing.T) {
	gw := &hFakeUDPGW{}
	conn := newUDPGWPacketConn(log.NewNOPFactory().Logger(), gw.dial, false)
	defer conn.Close()

	a := netip.MustParseAddrPort("198.51.100.1:53")
	b := netip.MustParseAddrPort("[2001:db8::2]:3478")
	for _, step := range []struct {
		to      netip.AddrPort
		payload string
	}{{a, "one"}, {b, "two"}, {a, "three"}} {
		_, err := conn.WriteTo([]byte(step.payload), net.UDPAddrFromAddrPort(step.to))
		require.NoError(t, err)
		payload, source, err := hReadFrom(t, conn)
		require.NoError(t, err)
		require.Equal(t, "reply:"+step.payload, payload)
		require.Equal(t, step.to, source)
	}
	require.Equal(t, []string{a.String(), b.String()}, gw.dialed())

	// an IPv4-mapped address is the same flow as the IPv4 one
	_, err := conn.WriteTo([]byte("four"), &net.UDPAddr{IP: net.ParseIP("::ffff:198.51.100.1"), Port: 53})
	require.NoError(t, err)
	_, source, err := hReadFrom(t, conn)
	require.NoError(t, err)
	require.Equal(t, a, source)
	require.Len(t, gw.dialed(), 2)
}

// udpgw carries no domain names, and QUIC is left to fall back to TCP: neither opens a flow.
func TestH_UDPGWPacketConnDropsDomainsAndQUIC(t *testing.T) {
	gw := &hFakeUDPGW{}
	conn := newUDPGWPacketConn(log.NewNOPFactory().Logger(), gw.dial, false)
	defer conn.Close()
	n, err := conn.WriteTo([]byte("x"), M.ParseSocksaddr("example.com:53"))
	require.NoError(t, err)
	require.Equal(t, 1, n)
	n, err = conn.WriteTo([]byte("quic"), &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 443})
	require.NoError(t, err)
	require.Equal(t, 4, n)
	require.Empty(t, gw.dialed())
}

// The udpgw channel closes with its tunnel. The packet connection fails then, so the session
// ends and the next one opens flows on the new tunnel; a reader waited until the UDP timeout.
func TestH_UDPGWPacketConnFailsWhenTunnelCloses(t *testing.T) {
	gw := &hFakeUDPGW{}
	conn := newUDPGWPacketConn(log.NewNOPFactory().Logger(), gw.dial, false)
	defer conn.Close()
	_, err := conn.WriteTo([]byte("one"), &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 5000})
	require.NoError(t, err)
	_, _, err = hReadFrom(t, conn)
	require.NoError(t, err)

	gw.mu.Lock()
	gw.ends[0].Close()
	gw.mu.Unlock()
	_, _, err = hReadFrom(t, conn)
	require.Error(t, err)
	require.ErrorContains(t, err, "udpgw flow to 198.51.100.1:5000")
	_, err = conn.WriteTo([]byte("two"), &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 5000})
	require.Error(t, err)
}

// Closing the packet connection closes its flows and ends a waiting reader.
func TestH_UDPGWPacketConnCloseEndsFlows(t *testing.T) {
	gw := &hFakeUDPGW{}
	conn := newUDPGWPacketConn(log.NewNOPFactory().Logger(), gw.dial, false)
	_, err := conn.WriteTo([]byte("one"), &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 5000})
	require.NoError(t, err)
	_, _, err = hReadFrom(t, conn)
	require.NoError(t, err)

	read := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadFrom(make([]byte, 16))
		read <- err
	}()
	require.NoError(t, conn.Close())
	select {
	case err = <-read:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(5 * time.Second):
		t.Fatal("ReadFrom did not return after Close")
	}
	gw.mu.Lock()
	end := gw.ends[0]
	gw.mu.Unlock()
	go func() {
		_, err := end.Read(make([]byte, 16))
		read <- err
	}()
	select {
	case err = <-read:
		require.ErrorIs(t, err, io.EOF) // the flow was closed
	case <-time.After(5 * time.Second):
		t.Fatal("the flow was not closed")
	}
}

// A flow idle for flowIdleTimeout is closed when the next one opens.
func TestH_UDPGWPacketConnClosesIdleFlows(t *testing.T) {
	gw := &hFakeUDPGW{}
	conn := newUDPGWPacketConn(log.NewNOPFactory().Logger(), gw.dial, false)
	defer conn.Close()
	_, err := conn.WriteTo([]byte("one"), &net.UDPAddr{IP: net.IPv4(198, 51, 100, 1), Port: 5000})
	require.NoError(t, err)
	_, _, err = hReadFrom(t, conn)
	require.NoError(t, err)

	conn.access.Lock()
	first := conn.flows[netip.MustParseAddrPort("198.51.100.1:5000")]
	conn.access.Unlock()
	first.lastActive.Store(time.Now().Add(-flowIdleTimeout - time.Second).UnixNano())

	_, err = conn.WriteTo([]byte("two"), &net.UDPAddr{IP: net.IPv4(198, 51, 100, 2), Port: 5000})
	require.NoError(t, err)
	payload, _, err := hReadFrom(t, conn)
	require.NoError(t, err, "closing an idle flow must not fail the connection")
	require.Equal(t, "reply:two", payload)
	conn.access.Lock()
	require.Len(t, conn.flows, 1)
	conn.access.Unlock()
}

// The QUIC handshake of a MASQUE tunnel that goes through Psiphon has no TCP to fall back to: it is
// carried on port 443 too (hiddify-core#272).
func TestH_OutboundCarriesTunnelQUIC(t *testing.T) {
	h := newTestOutbound(t, option.PsiphonOutboundOptions{})
	ctx := adapter.ContextWithTunnelQUIC(context.Background())
	endpoint := M.ParseSocksaddr("198.51.100.7:443")
	conn, err := h.ListenPacket(ctx, endpoint)
	require.NoError(t, err)
	defer conn.Close()
	// no controller in this test: the datagram is not dropped, its flow fails to open
	_, err = conn.WriteTo([]byte("initial"), endpoint.UDPAddr())
	require.ErrorContains(t, err, "controller not initialized")
	_, err = h.DialContext(ctx, N.NetworkUDP, endpoint)
	require.NotErrorIs(t, err, errQUIC)
}
