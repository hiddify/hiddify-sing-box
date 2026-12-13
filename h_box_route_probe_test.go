package box_test

import (
	"context"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func hRouteProbeBox(t *testing.T) (context.Context, adapter.RouteProber) {
	t.Helper()
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{
		"log": {"disabled": true},
		"dns": {"servers": [
			{"type": "hosts", "tag": "hosts", "predefined": {"blocked.test": ["10.9.8.7"], "direct.test": ["10.1.1.1"]}},
			{"type": "hosts", "tag": "by-rule", "predefined": {"rule.test": ["10.2.2.2"]}}
		],
		"rules": [
			{"domain_suffix": ["rule.test"], "server": "by-rule"}
		]},
		"outbounds": [
			{"type": "direct", "tag": "direct"},
			{"type": "direct", "tag": "proxy"},
			{"type": "selector", "tag": "select", "outbounds": ["proxy", "direct"], "default": "proxy"}
		],
		"route": {
			"rules": [
				{"inbound": "tun-in", "action": "sniff"},
				{"port": 53, "action": "hijack-dns"},
				{"domain_suffix": ["direct.test"], "outbound": "direct"},
				{"domain_suffix": ["rule.test"], "action": "resolve"},
				{"action": "resolve", "server": "hosts"},
				{"ip_cidr": ["10.9.8.0/24"], "action": "reject"}
			],
			"final": "select"
		}
	}`))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())
	prober, ok := instance.Router().(adapter.RouteProber)
	require.True(t, ok, "the router answers route probes")
	return ctx, prober
}

func hProbeMetadata(destination string, domain string) adapter.InboundContext {
	return adapter.InboundContext{
		Inbound:     "tun-in",
		InboundType: C.TypeTun,
		Network:     N.NetworkTCP,
		Destination: M.ParseSocksaddr(destination),
		Domain:      domain,
	}
}

// ProbeRoute tells which rule and outbound a connection would get, without opening it: the
// sniff rule has no connection to read, a resolve rule asks DNS (and the trace in the context
// shows which server), and a group shows what it selects.
func TestH_RouteProbe(t *testing.T) {
	ctx, prober := hRouteProbeBox(t)

	t.Run("a domain rule picks its outbound", func(t *testing.T) {
		probe := prober.ProbeRoute(ctx, hProbeMetadata("10.1.1.1:443", "direct.test"))
		require.NoError(t, probe.Err)
		require.Equal(t, 2, probe.RuleIndex)
		require.NotNil(t, probe.Rule)
		require.Equal(t, "direct", probe.Outbound)
		require.Equal(t, []string{"direct"}, probe.Chain)
	})

	t.Run("no rule: the final group and what it selects", func(t *testing.T) {
		traceCtx, trace := adapter.ContextWithDNSTrace(ctx)
		probe := prober.ProbeRoute(traceCtx, hProbeMetadata("example.org:443", ""))
		require.NoError(t, probe.Err)
		require.Equal(t, -1, probe.RuleIndex)
		require.Nil(t, probe.Rule)
		require.Equal(t, "select", probe.Outbound)
		require.Equal(t, []string{"select", "proxy"}, probe.Chain)
		require.Equal(t, []adapter.DNSTraceServer{{Tag: "hosts", Type: C.DNSTypeHosts}}, trace.Servers(),
			"the resolve rule asked the hosts server")
	})

	t.Run("a resolved address meets an IP rule", func(t *testing.T) {
		traceCtx, trace := adapter.ContextWithDNSTrace(ctx)
		probe := prober.ProbeRoute(traceCtx, hProbeMetadata("blocked.test:443", ""))
		require.Error(t, probe.Err, "the reject rule refuses it")
		require.Equal(t, 5, probe.RuleIndex)
		require.Empty(t, probe.Outbound)
		require.NotEmpty(t, probe.Metadata.DestinationAddresses, "the probe returns what the resolve found")
		require.Equal(t, []adapter.DNSTraceServer{{Tag: "hosts", Type: C.DNSTypeHosts}}, trace.Servers())
	})

	t.Run("DNS is hijacked", func(t *testing.T) {
		metadata := hProbeMetadata("172.19.0.2:53", "")
		metadata.Network = N.NetworkUDP
		probe := prober.ProbeRoute(ctx, metadata)
		require.NoError(t, probe.Err)
		require.Equal(t, 1, probe.RuleIndex)
		require.Equal(t, C.RuleActionTypeHijackDNS, probe.Rule.Action().Type())
		require.Empty(t, probe.Outbound)
	})
}

// A resolve rule without a server goes through the DNS rules: the trace names the rule that
// matched and the server it chose.
func TestH_RouteProbeDNSRules(t *testing.T) {
	ctx, prober := hRouteProbeBox(t)
	traceCtx, trace := adapter.ContextWithDNSTrace(ctx)
	probe := prober.ProbeRoute(traceCtx, hProbeMetadata("rule.test:443", ""))
	require.NoError(t, probe.Err)
	require.Equal(t, "select", probe.Outbound)
	// then the next resolve rule, with its own server, runs too
	require.Equal(t, []adapter.DNSTraceServer{{Tag: "by-rule", Type: C.DNSTypeHosts}, {Tag: "hosts", Type: C.DNSTypeHosts}}, trace.Servers())
	rules := trace.Rules()
	require.Len(t, rules, 1)
	require.Equal(t, 0, rules[0].Index)
	require.Contains(t, rules[0].Action, "by-rule")
}
