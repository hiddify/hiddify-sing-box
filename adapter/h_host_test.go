package adapter

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"

	"github.com/stretchr/testify/require"
)

type hHostRouter struct {
	Router
	asked   []InboundContext
	verdict PreMatchAction
}

func (r *hHostRouter) PreMatch(metadata InboundContext, _ []byte) PreMatchResult {
	r.asked = append(r.asked, metadata)
	return PreMatchResult{Action: r.verdict}
}

type hHostNetwork struct {
	NetworkManager
	port tun.RoutedPort
}

func (n hHostNetwork) HostPort() tun.RoutedPort { return n.port }

type hHostPort struct{ tun.Port }

func (hHostPort) RoutedPort() {}

func (hHostPort) PortAddresses() (netip.Addr, netip.Addr) {
	return netip.MustParseAddr("172.19.0.1"), netip.MustParseAddr("fdfe::1")
}

// In VPN mode a tunnel's server reached the host itself, whatever the route rules say.
func TestH_InboundHostFlowAsksTheRules(t *testing.T) {
	source := netip.MustParseAddrPort("10.0.0.1:1000")
	for destination, loopback := range map[string]string{"10.0.0.2:22": "127.0.0.1:22", "[fd00::2]:22": "[::1]:22"} {
		judge := func(router Router, port tun.RoutedPort) tun.FlowVerdict {
			return JudgeInboundHostFlow(context.Background(), router, InboundContext{Inbound: "wg"}, hHostNetwork{port: port}, log.NewNOPFactory().Logger(),
				uint8(header.TCPProtocolNumber), source, netip.MustParseAddrPort(destination))
		}
		for refused, action := range map[PreMatchAction]tun.FlowAction{PreMatchReject: tun.ActionReject, PreMatchDrop: tun.ActionDrop} {
			router := &hHostRouter{verdict: refused}
			require.Equal(t, action, judge(router, hHostPort{}).Action)
			require.Len(t, router.asked, 1)
			require.Equal(t, "wg", router.asked[0].Inbound)
			require.Equal(t, loopback, router.asked[0].Destination.String())
		}
		// the host, as before, when no rule refuses it
		for _, verdict := range []PreMatchAction{PreMatchContinue, PreMatchFlow, PreMatchBypass, PreMatchHijackDNS} {
			require.Equal(t, tun.ActionFlow, judge(&hHostRouter{verdict: verdict}, hHostPort{}).Action)
		}
		// without a TUN the connection comes to the router by itself
		router := &hHostRouter{verdict: PreMatchReject}
		require.Equal(t, tun.ActionAccept, judge(router, nil).Action)
		require.Empty(t, router.asked)
	}
}
