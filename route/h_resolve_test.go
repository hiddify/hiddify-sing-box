package route

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	R "github.com/sagernet/sing-box/route/rule"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// hDNS answers every lookup with addrs, or fails when addrs is empty.
type hDNS struct {
	adapter.DNSRouter
	addrs []netip.Addr
}

func (d hDNS) Lookup(context.Context, string, adapter.DNSQueryOptions) ([]netip.Addr, error) {
	if len(d.addrs) == 0 {
		return nil, E.New("NXDOMAIN")
	}
	return d.addrs, nil
}

func hResolveRouter(t *testing.T, dns hDNS) *Router {
	t.Helper()
	router := hNewTunnelRouter(t,
		option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RuleAction: option.RuleAction{Action: C.RuleActionTypeResolve},
			},
		},
		option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{IPCIDR: badoption.Listable[*badoption.Prefixable]{
					(*badoption.Prefixable)(&[]netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}[0]),
				}},
				RuleAction: option.RuleAction{
					Action:       C.RuleActionTypeRoute,
					RouteOptions: option.RouteActionOptions{Outbound: option.OutboundReference{Tag: "direct"}},
				},
			},
		},
		option.Rule{
			Type: C.RuleTypeDefault,
			DefaultOptions: option.DefaultRule{
				RawDefaultRule: option.RawDefaultRule{Domain: badoption.Listable[string]{"example.com"}},
				RuleAction: option.RuleAction{
					Action:       C.RuleActionTypeRoute,
					RouteOptions: option.RouteActionOptions{Outbound: option.OutboundReference{Tag: "proxy"}},
				},
			},
		},
	)
	router.dns = dns
	return router
}

// A resolved domain is matched by the IP rules after the resolve rule.
func TestH_ResolveFeedsIPRules(t *testing.T) {
	t.Parallel()
	router := hResolveRouter(t, hDNS{addrs: []netip.Addr{netip.MustParseAddr("10.1.2.3")}})
	selected, index, _, _, _, err := router.matchRule(context.Background(), hTunnelMetadata(), nil, nil)
	require.NoError(t, err)
	require.Equal(t, 1, index)
	require.Equal(t, "direct", selected.Action().(*R.RuleActionRoute).Outbound)
}

// A failed lookup no longer fails the connection: it goes on by its domain, as without the rule.
func TestH_ResolveFailureGoesOn(t *testing.T) {
	t.Parallel()
	router := hResolveRouter(t, hDNS{})
	metadata := hTunnelMetadata()
	selected, index, _, _, _, err := router.matchRule(context.Background(), metadata, nil, nil)
	require.NoError(t, err)
	require.Equal(t, 2, index)
	require.Equal(t, "proxy", selected.Action().(*R.RuleActionRoute).Outbound)
	require.Empty(t, metadata.DestinationAddresses)
}
