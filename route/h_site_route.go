package route

import (
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

var _ adapter.SiteRouter = (*Router)(nil)

// SiteOutbound implements [adapter.SiteRouter]. Unlike ProbeRoute it asks no DNS server: it is for a
// site whose name was just not resolved. So a rule by the site's address does not match.
func (r *Router) SiteOutbound(site string, from *adapter.InboundContext) (outboundTag string, routed bool) {
	metadata := adapter.InboundContext{
		Network:     N.NetworkTCP,
		Protocol:    C.ProtocolTLS,
		Domain:      site,
		Destination: M.ParseSocksaddrHostPort(site, 443),
	}
	if from != nil { // who asks
		metadata.Inbound, metadata.InboundType, metadata.User = from.Inbound, from.InboundType, from.User
		metadata.Source, metadata.ProcessInfo = from.Source, from.ProcessInfo
		metadata.SourceMACAddress, metadata.SourceHostname = from.SourceMACAddress, from.SourceHostname
	}
	for _, rule := range r.Rules() {
		metadata.ResetRuleCache()
		if !rule.Match(&metadata) {
			continue
		}
		switch action := rule.Action().(type) {
		case *R.RuleActionRoute:
			return action.Outbound, true
		case *R.RuleActionBypass:
			if action.Outbound != "" {
				return action.Outbound, true
			}
		case *R.RuleActionRouteOptions:
			applyRouteOptionsOverride(&metadata, action)
		case *R.RuleActionReject, *R.RuleActionHijackDNS:
			return "", false
		}
	}
	return r.outbound.Default().Tag(), true
}
