package adapter

import (
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
)

// OverDNSTunnel reports whether the traffic of outbound goes over a DNS tunnel now: it is one, a
// group selects one, or it dials through one. lookup finds an outbound by its tag.
func OverDNSTunnel(outbound Outbound, lookup func(tag string) (Outbound, bool)) bool {
	return overDNSTunnel(outbound, lookup, maxGroupDepth)
}

func overDNSTunnel(outbound Outbound, lookup func(tag string) (Outbound, bool), depth int) bool {
	if outbound == nil || depth == 0 {
		return false
	}
	if C.IsDNSTunnel(outbound.Type()) {
		return true
	}
	if group, isGroup := outbound.(OutboundGroup); isGroup {
		return overDNSTunnel(group.Selected(N.NetworkTCP), lookup, depth-1)
	}
	for _, dependency := range outbound.Dependencies() {
		if detour, loaded := lookup(dependency); loaded && overDNSTunnel(detour, lookup, depth-1) {
			return true
		}
	}
	return false
}
