package warp

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func hAddrs(list ...string) []netip.Addr {
	addrs := make([]netip.Addr, 0, len(list))
	for _, item := range list {
		addrs = append(addrs, netip.MustParseAddr(item))
	}
	return addrs
}

// An API-assigned peer outside the WARP ranges answers no handshake: it was dialled first, and
// the first start waited 15 s for the fallback address.
func TestH_OrderPeerOutsideRangesLast(t *testing.T) {
	peer, fallback := orderPeer("172.66.3.170", hAddrs("162.159.192.5"), peerOutsideLast)
	require.Equal(t, "162.159.192.5", peer)
	require.Equal(t, hAddrs("172.66.3.170"), fallback)

	// the first WARP address of the same family is taken; the others keep their order
	peer, fallback = orderPeer("172.66.3.170", hAddrs("2606:4700:d0::a29f:c001", "1.2.3.4", "188.114.97.3", "162.159.193.1"), peerOutsideLast)
	require.Equal(t, "188.114.97.3", peer)
	require.Equal(t, hAddrs("2606:4700:d0::a29f:c001", "1.2.3.4", "162.159.193.1", "172.66.3.170"), fallback)

	// no WARP address of the family: the well-known one
	peer, fallback = orderPeer("172.66.3.170", hAddrs("2606:4700:d0::a29f:c002"), peerOutsideLast)
	require.Equal(t, warpSeedIPv4.String(), peer)
	require.Equal(t, hAddrs("2606:4700:d0::a29f:c002", "172.66.3.170"), fallback)
	peer, fallback = orderPeer("2606:4700:3000::1", nil, peerOutsideLast)
	require.Equal(t, warpSeedIPv6.String(), peer)
	require.Equal(t, hAddrs("2606:4700:3000::1"), fallback)
}

func TestH_OrderPeerInRangeUnchanged(t *testing.T) {
	for _, address := range []string{"162.159.192.1", "188.114.98.224", "2606:4700:d0::a29f:c001"} {
		peer, fallback := orderPeer(address, hAddrs("2606:4700:d0::1"), peerOutsideLast)
		require.Equal(t, address, peer)
		require.Equal(t, hAddrs("2606:4700:d0::1"), fallback)
	}
}

func TestH_OrderPeerFirstKeepsOld(t *testing.T) {
	peer, fallback := orderPeer("172.66.3.170", hAddrs("162.159.192.5"), peerOutsideFirst)
	require.Equal(t, "172.66.3.170", peer)
	require.Equal(t, hAddrs("162.159.192.5"), fallback)
	for value, want := range map[string]string{"": peerOutsideLast, "last": peerOutsideLast, "first": peerOutsideFirst, "Keep": peerOutsideFirst} {
		mode, err := peerOutsideRangesMode(&option.WARPEndpointOptions{PeerOutsideRanges: value})
		require.NoError(t, err)
		require.Equal(t, want, mode, value)
	}
	_, err := peerOutsideRangesMode(&option.WARPEndpointOptions{PeerOutsideRanges: "middle"})
	require.ErrorContains(t, err, "peer_outside_ranges")
	_, err = NewWARPEndpoint(hTestContext(t), nil, hLogger(), "warp-tag", option.WARPEndpointOptions{PeerOutsideRanges: "middle"})
	require.ErrorContains(t, err, "peer_outside_ranges", "a bad value fails the config")
}

func TestH_OrderPeerDomainUntouched(t *testing.T) {
	peer, fallback := orderPeer("engage.cloudflareclient.com", hAddrs("162.159.192.5"), peerOutsideLast)
	require.Equal(t, "engage.cloudflareclient.com", peer)
	require.Equal(t, hAddrs("162.159.192.5"), fallback)
}

// The endpoint dials the plan: the profile's out-of-range peer last, also in the options of the
// inner endpoint; a configured server is dialled as it is.
func TestH_PeerPlanOutsideRangesInInnerOptions(t *testing.T) {
	options := option.WARPEndpointOptions{WARPConfig: hWARPConfig(t, hWARPConfigJSON)}
	options.FallbackAddress = hAddrs("2606:4700:d0::a29f:c001")
	ep := hNewWARP(t, hTestContext(t), options)
	plan := ep.planPeer(hTestContext(t), "172.66.3.170")
	require.Equal(t, warpSeedIPv4.String(), plan.peer)
	ep.peerPlan = plan
	inner := ep.peerOptions(modeWireGuard, plan.peer)
	require.Equal(t, hAddrs("2606:4700:d0::a29f:c001", "172.66.3.170"), []netip.Addr(inner.FallbackAddress))
	require.Zero(t, inner.MTU, "no NAT64, no MTU cap")
	// an endpoint the scanner found keeps fallback_address
	other := ep.peerOptions(modeWireGuard, "162.159.195.9")
	require.Equal(t, hAddrs("2606:4700:d0::a29f:c001"), []netip.Addr(other.FallbackAddress))

	options.Server = "172.66.3.170"
	ep = hNewWARP(t, hTestContext(t), options)
	require.Equal(t, "172.66.3.170", ep.planPeer(hTestContext(t), "172.66.3.170").peer)
}
