package route

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.RouteProber = (*Router)(nil)

// ProbeRoute walks the route rules for metadata as routeConnection and routePacketConnection
// do, without a connection: matchRule gets none, so sniff actions are skipped (a sniffed domain
// goes in metadata.Domain instead), and nothing is dialed. A resolve action does its lookup.
func (r *Router) ProbeRoute(ctx context.Context, metadata adapter.InboundContext) adapter.RouteProbe {
	if metadata.Network == "" {
		metadata.Network = N.NetworkTCP
	}
	ctx = adapter.WithContext(ctx, &metadata)
	probe := adapter.RouteProbe{RuleIndex: -1}
	selectedRule, selectedRuleIndex, buffers, packetBuffers, err := r.matchRule(ctx, &metadata, nil, nil)
	// without a connection there is nothing to sniff, so nothing was read; release it anyway
	buf.ReleaseMulti(buffers)
	N.ReleaseMultiPacketBuffer(packetBuffers)
	probe.Metadata = metadata
	if err != nil {
		probe.Err = err
		return probe
	}
	if selectedRule != nil {
		probe.Rule = selectedRule
		probe.RuleIndex = selectedRuleIndex
	}
	var selectedOutbound adapter.Outbound
	if selectedRule != nil {
		switch action := selectedRule.Action().(type) {
		case *R.RuleActionRoute:
			var loaded bool
			selectedOutbound, loaded = r.outbound.Outbound(action.Outbound)
			if !loaded {
				probe.Outbound = action.Outbound
				probe.Err = E.New("outbound not found: ", action.Outbound)
				return probe
			}
		case *R.RuleActionBypass:
			var loaded bool
			selectedOutbound, loaded = r.outbound.Outbound(action.Outbound)
			if !loaded {
				probe.Outbound = action.Outbound
				probe.Err = E.New("outbound not found: ", action.Outbound)
				return probe
			}
		case *R.RuleActionReject:
			// not action.Error: it counts toward the flood limit that makes the rule drop real
			// connections, and gives nil for reply, which still rejects (TCP cannot take it)
			cause := R.ErrReset
			if action.Method == C.RuleActionRejectMethodDrop {
				cause = R.ErrDrop
			}
			probe.Err = &R.RejectedError{Cause: cause}
			return probe
		case *R.RuleActionHijackDNS:
			return probe
		}
	}
	if selectedOutbound == nil {
		selectedOutbound = r.outbound.Default()
	}
	probe.Outbound = selectedOutbound.Tag()
	chain, err := resolveOutbound(selectedOutbound, metadata.Network)
	for _, outbound := range chain {
		probe.Chain = append(probe.Chain, outbound.Tag())
	}
	probe.Err = err
	return probe
}
