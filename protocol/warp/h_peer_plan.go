package warp

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-box/hiddify/nat64"
	"github.com/sagernet/sing-box/option"
)

// peerPlan is how the inner WireGuard or AmneziaWG endpoint reaches a peer taken from the
// profile: the address it dials first, its fallback addresses in order (they replace
// fallback_address), and an MTU cap (0 for none). It holds for the inner endpoints made for that
// address (the port rotation makes one per port), not for an endpoint the scanner found.
type peerPlan struct {
	peer     string
	fallback []netip.Addr
	mtu      uint32
	nat64    []nat64.Prefix // the gateways in the plan, to remember the one that worked
}

// planPeer is the plan for the profile's peer address: one outside the WARP ranges last (see
// h_peer_order.go), then, behind a detour, through a public NAT64 (see h_nat64.go).
func (w *WARPEndpoint) planPeer(ctx context.Context, address string) *peerPlan {
	peer, fallback := w.profilePeer(address, w.options.FallbackAddress)
	plan := &peerPlan{peer: peer, fallback: fallback}
	w.nat64Routes(ctx, plan)
	return plan
}

// peerOptions are the options of an inner endpoint of mode for peerAddr: innerOptions, with the
// fallback addresses and MTU cap of the plan when the endpoint is for its peer.
func (w *WARPEndpoint) peerOptions(mode string, peerAddr string) option.WARPEndpointOptions {
	options := w.innerOptions(mode)
	w.mtx.Lock()
	plan := w.peerPlan
	w.mtx.Unlock()
	if plan == nil || plan.peer != peerAddr {
		return options
	}
	options.FallbackAddress = plan.fallback
	if plan.mtu > 0 && (options.MTU == 0 || options.MTU > plan.mtu) {
		options.MTU = plan.mtu
	}
	return options
}
