package adapter

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
)

// JudgeInboundHostFlow is JudgeHostFlow for a flow that came in through a tunnel, to the address this device has
// in it. With a TUN the flow went to the host past the route rules, so a rule that refuses what comes in through
// the endpoint did nothing in VPN mode. Now the rules may refuse it; metadata is what they see besides the
// addresses. They see the loopback address, as without a TUN, where the connection is routed to it.
func JudgeInboundHostFlow(ctx context.Context, router Router, metadata InboundContext, networkManager NetworkManager, logger log.ContextLogger, network uint8, source netip.AddrPort, destination netip.AddrPort) tun.FlowVerdict {
	if networkManager.HostPort() != nil {
		loopback := netip.AddrFrom4([4]byte{127, 0, 0, 1})
		if destination.Addr().Is6() {
			loopback = netip.IPv6Loopback()
		}
		verdict := JudgeFlow(router, metadata, network, source, netip.AddrPortFrom(loopback, destination.Port()), nil)
		if verdict.Action == tun.ActionReject || verdict.Action == tun.ActionDrop {
			return verdict
		}
	}
	return JudgeHostFlow(ctx, networkManager, logger, network, source, destination)
}
