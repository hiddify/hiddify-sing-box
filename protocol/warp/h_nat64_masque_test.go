package warp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// MASQUE in MASQUE (#235): the inner MASQUE peer goes through the first NAT64 that answers.
func TestH_NAT64MASQUEPeerThroughGateway(t *testing.T) {
	ep, probed := hNAT64Endpoint(t, &option.WARPNAT64Options{Countries: []string{"GB"}, ProbeTimeout: badoption.Duration(100 * time.Millisecond)}, hPrefixGB)
	peer, routed := ep.nat64MASQUEPeer(hTestContext(t), netip.MustParseAddr("162.159.198.1"), 0)
	require.True(t, routed)
	require.Equal(t, netip.MustParseAddr("2a00:1098:2c::5:a29f:c601"), peer.Addr())
	require.Zero(t, peer.Port(), "the tunnel keeps the profile's port")
	require.NotEmpty(t, *probed)
	last := ep.nat64Last.Load()
	require.NotNil(t, last)
	require.Equal(t, hPrefixGB, *last, "remembered, tried first next time")
}

func TestH_NAT64MASQUEPeerAutoWithoutAnswerDialsDirectly(t *testing.T) {
	ep, _ := hNAT64Endpoint(t, &option.WARPNAT64Options{Mode: "auto", ProbeTimeout: badoption.Duration(50 * time.Millisecond)})
	_, routed := ep.nat64MASQUEPeer(hTestContext(t), netip.MustParseAddr("162.159.198.1"), 443)
	require.False(t, routed)
}

func TestH_NAT64MASQUEPeerOnlyWithoutAnswerTriesGateway(t *testing.T) {
	ep, _ := hNAT64Endpoint(t, &option.WARPNAT64Options{Countries: []string{"NL"}, ProbeTimeout: badoption.Duration(50 * time.Millisecond)})
	peer, routed := ep.nat64MASQUEPeer(hTestContext(t), netip.MustParseAddr("162.159.198.1"), 443)
	require.True(t, routed, "only mode never leaks the country")
	require.True(t, hPrefixNL.Contains(peer.Addr()))
	require.Equal(t, uint16(443), peer.Port())
}

func TestH_NAT64MASQUEPeerOff(t *testing.T) {
	for name, nat64Options := range map[string]*option.WARPNAT64Options{"nil": nil, "off": {Mode: "off"}} {
		ep, probed := hNAT64Endpoint(t, nat64Options, hPrefixGB)
		_, routed := ep.nat64MASQUEPeer(hTestContext(t), netip.MustParseAddr("162.159.198.1"), 0)
		require.False(t, routed, name)
		require.Empty(t, *probed, name)
	}
	// an IPv6 peer: a NAT64 carries IPv4 only
	ep, probed := hNAT64Endpoint(t, &option.WARPNAT64Options{Mode: "auto"}, hPrefixGB)
	_, routed := ep.nat64MASQUEPeer(hTestContext(t), netip.MustParseAddr("2606:4700:103::1"), 0)
	require.False(t, routed)
	require.Empty(t, *probed)
}
