package psiphon

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type hNamedTransport struct {
	adapter.DNSTransport
	tag string
}

type hDNSServers struct {
	adapter.DNSTransportManager
	servers map[string]adapter.DNSTransport
}

func (m hDNSServers) Transport(tag string) (adapter.DNSTransport, bool) {
	server, loaded := m.servers[tag]
	return server, loaded
}

type hDefaultResolver struct{ hNetworkManager }

func (hDefaultResolver) DefaultOptions() adapter.NetworkOptions {
	return adapter.NetworkOptions{DomainResolver: "dns-direct"}
}

type hLookups struct {
	adapter.DNSRouter
	asked []adapter.DNSQueryOptions
}

func (r *hLookups) Lookup(_ context.Context, _ string, options adapter.DNSQueryOptions) ([]netip.Addr, error) {
	r.asked = append(r.asked, options)
	return []netip.Addr{netip.MustParseAddr("192.0.2.1")}, nil
}

// hiddify-app#3215: the scanner's names were left to the DNS rules, whose last server (the remote DNS)
// is reached through the proxies behind this Psiphon: it waited for itself. They go to the default
// domain resolver, or to the outbound's own, also one that a hot reload put in place of the other.
func TestH_PsiphonScannerResolver(t *testing.T) {
	t.Parallel()
	servers := map[string]adapter.DNSTransport{
		"dns-direct": &hNamedTransport{tag: "dns-direct"},
		"dns-own":    &hNamedTransport{tag: "dns-own"},
	}
	asked := func(options option.PsiphonOutboundOptions) adapter.DNSQueryOptions {
		lookups := &hLookups{}
		ctx := service.ContextWith[adapter.NetworkManager](context.Background(), hDefaultResolver{})
		ctx = service.ContextWith[adapter.DNSTransportManager](ctx, hDNSServers{servers: servers})
		ctx = service.ContextWith[adapter.DNSRouter](ctx, lookups)
		options.DataDirectory = t.TempDir()
		out, err := NewOutbound(ctx, nil, log.NewNOPFactory().Logger(), "psiphon", options)
		require.NoError(t, err)
		defer out.(*Outbound).cancel()
		servers["dns-direct"] = &hNamedTransport{tag: "dns-direct"} // a hot reload
		addresses, err := out.(*Outbound).scanner.resolve(context.Background(), "www.example.com")
		require.NoError(t, err)
		require.Len(t, addresses, 1)
		require.Len(t, lookups.asked, 1)
		require.Equal(t, C.DomainStrategyIPv4Only, lookups.asked[0].Strategy)
		return lookups.asked[0]
	}

	byDefault := asked(option.PsiphonOutboundOptions{})
	require.Same(t, servers["dns-direct"], byDefault.Transport)

	own := option.PsiphonOutboundOptions{}
	own.DomainResolver = &option.DomainResolveOptions{Server: "dns-own"}
	require.Same(t, servers["dns-own"], asked(own).Transport)
}
