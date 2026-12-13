package warp

import (
	"net/netip"
	"strings"

	"github.com/sagernet/sing-box/common/cloudflare"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// A device's profile names the WireGuard peer by an address the API chose. Cloudflare now hands
// some new devices an address outside its WARP ranges (172.66.x), which answers no handshake.
// When the endpoint dials that peer (behind a detour, or without the scanner, or when the scan
// found nothing), the first start waited for the fallback address, 15 s later. Now, with
// peer_outside_ranges "last" (the default), such an address is tried last: the tunnel starts on a
// WARP address of the same family (the first such fallback_address, else WARP's well-known one),
// then the other fallback addresses, then the profile's own. "first" keeps the old order.

const (
	peerOutsideLast  = "last"
	peerOutsideFirst = "first"
)

// Well-known WARP WireGuard addresses, which serve every device.
var (
	warpSeedIPv4 = netip.MustParseAddr("162.159.192.1")
	warpSeedIPv6 = netip.MustParseAddr("2606:4700:d0::a29f:c001")
)

// peerOutsideRangesMode is the peer_outside_ranges of options, checked.
func peerOutsideRangesMode(options *option.WARPEndpointOptions) (string, error) {
	switch strings.ToLower(strings.TrimSpace(options.PeerOutsideRanges)) {
	case "", peerOutsideLast:
		return peerOutsideLast, nil
	case peerOutsideFirst, "keep":
		return peerOutsideFirst, nil
	}
	return "", E.New("warp: unknown peer_outside_ranges: ", options.PeerOutsideRanges, ` (expected "last" or "first")`)
}

// orderPeer is the peer to dial and the fallback addresses, with a peer address outside
// Cloudflare's WARP ranges moved last (mode "last"). A domain, an address in the ranges, and
// mode "first" are left as they are.
func orderPeer(address string, fallback []netip.Addr, mode string) (string, []netip.Addr) {
	if mode == peerOutsideFirst {
		return address, fallback
	}
	peer, err := netip.ParseAddr(address)
	if err != nil || cloudflare.IsWARPAddress(peer) {
		return address, fallback
	}
	peer = peer.Unmap()
	first := -1
	for i, candidate := range fallback {
		if candidate.Unmap().Is4() == peer.Is4() && cloudflare.IsWARPAddress(candidate) {
			first = i
			break
		}
	}
	var replacement netip.Addr
	ordered := make([]netip.Addr, 0, len(fallback)+1)
	if first >= 0 {
		replacement = fallback[first]
		ordered = append(ordered, fallback[:first]...)
		ordered = append(ordered, fallback[first+1:]...)
	} else {
		replacement = warpSeedIPv4
		if peer.Is6() {
			replacement = warpSeedIPv6
		}
		ordered = append(ordered, fallback...)
	}
	kept := ordered[:0]
	for _, candidate := range ordered {
		if candidate != peer && candidate != replacement {
			kept = append(kept, candidate)
		}
	}
	return replacement.String(), append(kept, peer)
}

// profilePeer is the peer address of config to dial and its fallback addresses: the configured
// server as it is, otherwise the profile's with an address outside the WARP ranges last.
func (w *WARPEndpoint) profilePeer(address string, fallback []netip.Addr) (string, []netip.Addr) {
	if w.options.Server != "" {
		return address, fallback
	}
	mode, _ := peerOutsideRangesMode(&w.options) // checked when the endpoint was made
	ordered, orderedFallback := orderPeer(address, fallback, mode)
	if ordered != address {
		w.logger.InfoContext(w.ctx, "WARP: the profile's peer ", address, " is outside Cloudflare's WARP ranges, trying ", ordered, " first and it last")
	}
	return ordered, orderedFallback
}
