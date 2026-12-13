package warp

import (
	"context"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/nat64"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

var (
	hPrefixNL = netip.MustParsePrefix("2a00:1098:2b::1:0:0/96")
	hPrefixGB = netip.MustParsePrefix("2a00:1098:2c::5:0:0/96")
)

// hNAT64Endpoint is a warp endpoint behind a detour whose NAT64 probes answer only through
// the prefixes in answering, and records the addresses probed.
func hNAT64Endpoint(t *testing.T, nat64Options *option.WARPNAT64Options, answering ...netip.Prefix) (*WARPEndpoint, *[]netip.AddrPort) {
	options := option.WARPEndpointOptions{WARPConfig: hWARPConfig(t, hWARPConfigJSON), NAT64: nat64Options}
	options.Detour = "masque-outer"
	options.FallbackAddress = hAddrs("2606:4700:d0::a29f:c001")
	ep := hNewWARP(t, hTestContext(t), options)
	var (
		access sync.Mutex
		probed []netip.AddrPort
	)
	ep.nat64Dial = func(ctx context.Context, address netip.AddrPort) error {
		access.Lock()
		probed = append(probed, address)
		access.Unlock()
		for _, prefix := range answering {
			if prefix.Contains(address.Addr()) {
				return nil
			}
		}
		<-ctx.Done() // a NAT64 that does not answer: the probe times out
		return ctx.Err()
	}
	return ep, &probed
}

func TestH_NAT64OffKeepsPeer(t *testing.T) {
	for name, nat64Options := range map[string]*option.WARPNAT64Options{"nil": nil, "off": {Mode: "off"}, "empty": {}} {
		ep, probed := hNAT64Endpoint(t, nat64Options, hPrefixGB)
		plan := ep.planPeer(hTestContext(t), "162.159.192.1")
		require.Equal(t, "162.159.192.1", plan.peer, name)
		require.Equal(t, hAddrs("2606:4700:d0::a29f:c001"), plan.fallback, name)
		require.Zero(t, plan.mtu, name)
		require.Empty(t, *probed, name)
	}
	// on, but no detour
	options := option.WARPEndpointOptions{WARPConfig: hWARPConfig(t, hWARPConfigJSON), NAT64: &option.WARPNAT64Options{Mode: "auto"}}
	ep := hNewWARP(t, hTestContext(t), options)
	ep.nat64Dial = func(context.Context, netip.AddrPort) error { t.Fatal("probed without a detour"); return nil }
	require.Equal(t, "162.159.192.1", ep.planPeer(hTestContext(t), "162.159.192.1").peer)
}

func TestH_NAT64AutoDropsSilentPrefixes(t *testing.T) {
	ep, probed := hNAT64Endpoint(t, &option.WARPNAT64Options{Mode: "auto", ProbeTimeout: badoption.Duration(100 * time.Millisecond)}, hPrefixGB)
	plan := ep.planPeer(hTestContext(t), "162.159.192.1")
	gb := netip.MustParseAddr("2a00:1098:2c::5:a29f:c001")
	require.Equal(t, gb.String(), plan.peer)
	require.Equal(t, hAddrs("162.159.192.1", "2606:4700:d0::a29f:c001"), plan.fallback, "then direct, then fallback_address")
	require.Equal(t, uint32(defaultNAT64MTU), plan.mtu)
	require.Len(t, *probed, 5, "every built-in NAT64 is probed")
	for _, address := range *probed {
		require.Equal(t, uint16(443), address.Port())
		_, known := nat64.Find(plan.nat64, address.Addr())
		require.Equal(t, hPrefixGB.Contains(address.Addr()), known)
		bytes := address.Addr().As16()
		require.Equal(t, [4]byte{1, 1, 1, 1}, [4]byte(bytes[12:]), "probe_address embedded")
	}

	// wired into the inner endpoint: the NAT64 address is the peer, with the fallback list and MTU
	ep.peerPlan = plan
	inner := ep.peerOptions(modeWireGuard, plan.peer)
	require.Equal(t, plan.fallback, []netip.Addr(inner.FallbackAddress))
	require.Equal(t, uint32(1200), inner.MTU)
}

func TestH_NAT64AutoNoneAnswersDialsDirect(t *testing.T) {
	ep, _ := hNAT64Endpoint(t, &option.WARPNAT64Options{Mode: "auto", ProbeTimeout: badoption.Duration(50 * time.Millisecond)})
	plan := ep.planPeer(hTestContext(t), "162.159.192.1")
	require.Equal(t, "162.159.192.1", plan.peer)
	require.Equal(t, hAddrs("2606:4700:d0::a29f:c001"), plan.fallback)
	require.Zero(t, plan.mtu)
}

func TestH_NAT64OnlyNeverDirect(t *testing.T) {
	// countries without a mode mean only
	ep, probed := hNAT64Endpoint(t, &option.WARPNAT64Options{Countries: []string{"nl", "GB"}, ProbeTimeout: badoption.Duration(50 * time.Millisecond)}, hPrefixNL, hPrefixGB)
	plan := ep.planPeer(hTestContext(t), "162.159.192.1")
	require.Len(t, *probed, 2, "only the countries named")
	all := append([]netip.Addr{netip.MustParseAddr(plan.peer)}, plan.fallback...)
	require.Len(t, all, 2)
	for _, address := range all {
		require.True(t, hPrefixNL.Contains(address) || hPrefixGB.Contains(address), address)
	}

	// none answers: the NAT64s anyway, never directly; fallback_address is dropped
	custom := "64:ff9b:1::/96"
	ep, _ = hNAT64Endpoint(t, &option.WARPNAT64Options{Mode: "only", Prefixes: []string{custom}, ProbeTimeout: badoption.Duration(50 * time.Millisecond)})
	plan = ep.planPeer(hTestContext(t), "162.159.192.1")
	require.Equal(t, "64:ff9b:1::a29f:c001", plan.peer)
	require.Empty(t, plan.fallback)

	// an IPv6 peer goes through the NAT64 as WARP's well-known IPv4 address
	ep, _ = hNAT64Endpoint(t, &option.WARPNAT64Options{Prefixes: []string{custom}}, netip.MustParsePrefix(custom))
	plan = ep.planPeer(hTestContext(t), "2606:4700:d0::a29f:c001")
	require.Equal(t, "64:ff9b:1::a29f:c001", plan.peer)
}

func TestH_NAT64CapsMTU(t *testing.T) {
	ep, _ := hNAT64Endpoint(t, &option.WARPNAT64Options{Mode: "auto", ProbeTimeout: badoption.Duration(50 * time.Millisecond)}, hPrefixGB)
	ep.options.MTU = 1240
	ep.peerPlan = ep.planPeer(hTestContext(t), "162.159.192.1")
	require.Equal(t, uint32(1200), ep.peerOptions(modeWireGuard, ep.peerPlan.peer).MTU)
	ep.options.MTU = 1100
	require.Equal(t, uint32(1100), ep.peerOptions(modeWireGuard, ep.peerPlan.peer).MTU, "a lower MTU stays")

	ep, _ = hNAT64Endpoint(t, nil)
	ep.options.MTU = 1240
	ep.peerPlan = ep.planPeer(hTestContext(t), "162.159.192.1")
	require.Equal(t, uint32(1240), ep.peerOptions(modeWireGuard, ep.peerPlan.peer).MTU, "without NAT64 it stays")
}

func TestH_NAT64LastGoodFirst(t *testing.T) {
	ep, probed := hNAT64Endpoint(t, &option.WARPNAT64Options{Mode: "auto", ProbeTimeout: badoption.Duration(50 * time.Millisecond)}, nat64.Public[2][0].Net, hPrefixNL)
	us := nat64.Public[2][0].Net
	ep.nat64Last.Store(&us)
	plan := ep.planPeer(hTestContext(t), "162.159.192.1")
	require.True(t, us.Contains(netip.MustParseAddr(plan.peer)), plan.peer)
	require.NotEmpty(t, *probed)

	// the watch remembers the NAT64 the first handshake went through
	ep, _ = hNAT64Endpoint(t, &option.WARPNAT64Options{Mode: "auto", ProbeTimeout: badoption.Duration(50 * time.Millisecond)}, hPrefixGB)
	plan = ep.planPeer(hTestContext(t), "162.159.192.1")
	saved := nat64HandshakeWatchInterval
	nat64HandshakeWatchInterval = 10 * time.Millisecond
	defer func() { nat64HandshakeWatchInterval = saved }()
	inner := &hStatusEndpoint{status: "public_key=11\nendpoint=[" + plan.peer + "]:2408\nlast_handshake_time_sec=1700000000\n"}
	done := make(chan struct{})
	ep.watchNAT64(done, inner, plan)
	require.NotNil(t, ep.nat64Last.Load())
	require.Equal(t, hPrefixGB, *ep.nat64Last.Load())
}

func TestH_NAT64ConfigChecked(t *testing.T) {
	for name, bad := range map[string]*option.WARPNAT64Options{
		"mode":          {Mode: "sometimes"},
		"country":       {Countries: []string{"JP"}},
		"prefix":        {Prefixes: []string{"2a00:1098:2b::/64"}},
		"probe_address": {Mode: "auto", ProbeAddress: "[2606:4700::1]:443"},
	} {
		_, err := NewWARPEndpoint(hTestContext(t), nil, hLogger(), "warp-tag", option.WARPEndpointOptions{NAT64: bad})
		require.ErrorContains(t, err, "nat64", name)
	}
	settings, err := parseNAT64(&option.WARPNAT64Options{Mode: "auto"})
	require.NoError(t, err)
	require.Equal(t, nat64Settings{mode: nat64Auto, timeout: 4 * time.Second, probe: netip.MustParseAddrPort("1.1.1.1:443"), mtu: 1200}, settings)
	settings, err = parseNAT64(&option.WARPNAT64Options{Prefixes: []string{"64:ff9b::"}})
	require.NoError(t, err)
	require.Equal(t, nat64Only, settings.mode, "prefixes without a mode mean only")
}

// connect dials the plan: the NAT64 address is the peer of the inner endpoint it makes, and the
// plan is published for it (and for the port rotation's endpoints).
func TestH_NAT64ConnectUsesPlan(t *testing.T) {
	ep, _ := hNAT64Endpoint(t, &option.WARPNAT64Options{Mode: "auto", ProbeTimeout: badoption.Duration(50 * time.Millisecond)}, hPrefixGB)
	session, _ := ep.beginSession()
	finished := make(chan struct{})
	go func() {
		ep.connect(session, ep.options.WARPConfig) // the detour is missing: the inner endpoint is retried
		close(finished)
	}()
	var plan *peerPlan
	require.Eventually(t, func() bool {
		ep.mtx.Lock()
		defer ep.mtx.Unlock()
		plan = ep.peerPlan
		return plan != nil
	}, 3*time.Second, 10*time.Millisecond)
	require.Equal(t, "2a00:1098:2c::5:a29f:c001", plan.peer)
	require.Equal(t, uint32(1200), ep.peerOptions(modeWireGuard, plan.peer).MTU)
	ep.endSession()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("connect did not end with its session")
	}
}

// A server given as an IP address (Aether's --gool-peer, an aether:// link's inner endpoint) goes
// through the NAT64 too; a server name does not, since a NAT64 carries only IPv4 addresses.
func TestH_NAT64ServerAddress(t *testing.T) {
	ep, probed := hNAT64Endpoint(t, &option.WARPNAT64Options{Mode: "auto", ProbeTimeout: badoption.Duration(50 * time.Millisecond)}, hPrefixGB)
	ep.options.Server = "162.159.192.5"
	plan := ep.planPeer(hTestContext(t), "162.159.192.5")
	require.Equal(t, "2a00:1098:2c::5:a29f:c005", plan.peer)
	require.NotEmpty(t, *probed)

	ep, probed = hNAT64Endpoint(t, &option.WARPNAT64Options{Mode: "auto"}, hPrefixGB)
	ep.options.Server = "engage.cloudflareclient.com"
	require.Equal(t, "162.159.192.1", ep.planPeer(hTestContext(t), "162.159.192.1").peer)
	require.Empty(t, *probed)
}
