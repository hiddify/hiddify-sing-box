package tls

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type hECHTestConfig struct {
	ECHCapableConfig
	echConfigList []byte
}

func (c *hECHTestConfig) ServerName() string           { return "example.org" }
func (c *hECHTestConfig) ECHConfigList() []byte        { return c.echConfigList }
func (c *hECHTestConfig) SetECHConfigList(list []byte) { c.echConfigList = list }
func (c *hECHTestConfig) Clone() Config                { return &hECHTestConfig{echConfigList: c.echConfigList} }

// hECHTestRouter answers HTTPS queries with an ECH config and the TTL a DNS rule may rewrite it to.
type hECHTestRouter struct {
	adapter.DNSRouter
	ttl     uint32
	queries int
	name    string
	options adapter.DNSQueryOptions
	asked   []string
	fail    map[string]error // by server tag: the error of a query through it
	noECH   map[string]bool  // by server tag: it answers without an ECH config
}

func (r *hECHTestRouter) Exchange(ctx context.Context, message *mDNS.Msg, options adapter.DNSQueryOptions) (*mDNS.Msg, error) {
	r.queries++
	r.name = message.Question[0].Name
	r.options = options
	tag := options.Transport.(*hECHTestTransport).tag
	r.asked = append(r.asked, tag)
	if err := r.fail[tag]; err != nil {
		return nil, err
	}
	if r.noECH[tag] {
		return &mDNS.Msg{MsgHdr: mDNS.MsgHdr{Response: true, Rcode: mDNS.RcodeSuccess}}, nil
	}
	record := &mDNS.HTTPS{SVCB: mDNS.SVCB{
		Hdr:   mDNS.RR_Header{Name: r.name, Rrtype: mDNS.TypeHTTPS, Class: mDNS.ClassINET, Ttl: r.ttl},
		Value: []mDNS.SVCBKeyValue{&mDNS.SVCBECHConfig{ECH: []byte("ech-config-list")}},
	}}
	return &mDNS.Msg{MsgHdr: mDNS.MsgHdr{Response: true, Rcode: mDNS.RcodeSuccess}, Answer: []mDNS.RR{record}}, nil
}

// hECHTestTransports is the DNS servers of a Hiddify config: several, so none is "the only one".
type hECHTestTransports struct {
	adapter.DNSTransportManager
	transports map[string]adapter.DNSTransport
}

func (m *hECHTestTransports) Default() adapter.DNSTransport { return m.transports[hECHRemoteResolver] }

func (m *hECHTestTransports) Transport(tag string) (adapter.DNSTransport, bool) {
	transport, loaded := m.transports[tag]
	return transport, loaded
}

type hECHTestTransport struct {
	adapter.DNSTransport
	tag string
}

func (t *hECHTestTransport) Tag() string { return t.tag }

// hECHTestNetwork carries route.default_domain_resolver, which hiddify-core always sets.
type hECHTestNetwork struct {
	adapter.NetworkManager
	options adapter.NetworkOptions
}

func (n *hECHTestNetwork) DefaultOptions() adapter.NetworkOptions { return n.options }

const (
	hECHDefaultResolver  = "dns-direct-group"
	hECHOutboundResolver = "dns-outbound"
	hECHRemoteResolver   = "dns-remote"
)

func hECHTestClient(t *testing.T, ttl uint32) (*hECHTestRouter, *ECHClientConfig) {
	t.Helper()
	return hECHTestClientWithResolver(t, ttl, nil)
}

func hECHTestClientWithResolver(t *testing.T, ttl uint32, domainResolver *option.DomainResolveOptions) (*hECHTestRouter, *ECHClientConfig) {
	t.Helper()
	router, client := hECHTestUnfetched(t, ttl, domainResolver)
	require.NoError(t, client.FetchConfig(context.Background()))
	require.Equal(t, "cloudflare-ech.com.", router.name)
	require.Equal(t, "ech-config-list", string(client.ECHConfigList()))
	return router, client
}

func hECHTestUnfetched(t *testing.T, ttl uint32, domainResolver *option.DomainResolveOptions) (*hECHTestRouter, *ECHClientConfig) {
	t.Helper()
	router := &hECHTestRouter{ttl: ttl}
	ctx := service.ContextWith[adapter.DNSRouter](context.Background(), router)
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, &hECHTestTransports{transports: map[string]adapter.DNSTransport{
		hECHDefaultResolver:  &hECHTestTransport{tag: hECHDefaultResolver},
		hECHOutboundResolver: &hECHTestTransport{tag: hECHOutboundResolver},
		hECHRemoteResolver:   &hECHTestTransport{tag: hECHRemoteResolver},
	}})
	ctx = service.ContextWith[adapter.NetworkManager](ctx, &hECHTestNetwork{options: adapter.NetworkOptions{DomainResolver: hECHDefaultResolver}})
	config, err := parseECHClientConfig(ctx, &hECHTestConfig{}, option.OutboundTLSOptions{
		ECH: &option.OutboundECHOptions{Enabled: true, QueryServerName: "cloudflare-ech.com"},
	}, domainResolver, false)
	require.NoError(t, err)
	return router, config.(*ECHClientConfig)
}

// The ECH config is asked of the direct resolver first, and of the remote one (the DNS final
// server) only when the direct one fails or answers without a config, as a censoring network may.
func TestH_ECHFallsBackToRemoteResolver(t *testing.T) {
	router, _ := hECHTestClient(t, 300)
	require.Equal(t, []string{hECHDefaultResolver}, router.asked, "the direct answer is enough")

	for name, setup := range map[string]func(*hECHTestRouter){
		"direct fails":   func(r *hECHTestRouter) { r.fail = map[string]error{hECHDefaultResolver: os.ErrDeadlineExceeded} },
		"direct no ECH":  func(r *hECHTestRouter) { r.noECH = map[string]bool{hECHDefaultResolver: true} },
		"direct refused": func(r *hECHTestRouter) { r.fail = map[string]error{hECHDefaultResolver: errors.New("refused")} },
	} {
		router, client := hECHTestUnfetched(t, 300, nil)
		setup(router)
		require.NoError(t, client.FetchConfig(context.Background()), name)
		require.Equal(t, []string{hECHDefaultResolver, hECHRemoteResolver}, router.asked, name)
		require.True(t, router.options.DisableCache, name)
		require.Equal(t, "ech-config-list", string(client.ECHConfigList()), name)
	}

	router, client := hECHTestUnfetched(t, 300, nil)
	router.fail = map[string]error{hECHDefaultResolver: errors.New("direct down"), hECHRemoteResolver: errors.New("remote down")}
	err := client.FetchConfig(context.Background())
	require.ErrorContains(t, err, "direct down")
	require.ErrorContains(t, err, "remote down")
}

// The ECH config is fetched through the resolver that resolves the server's address (the
// outbound's domain_resolver, else route.default_domain_resolver), and never from the DNS cache,
// whose TTLs a config may stretch to a day (hiddify-app#2539).
func TestH_ECHFetchSkipsDNSCache(t *testing.T) {
	router, _ := hECHTestClient(t, 300)
	require.Equal(t, hECHDefaultResolver, router.options.Transport.(*hECHTestTransport).tag)
	require.True(t, router.options.DisableCache)

	router, _ = hECHTestClientWithResolver(t, 300, &option.DomainResolveOptions{Server: hECHOutboundResolver})
	require.Equal(t, hECHOutboundResolver, router.options.Transport.(*hECHTestTransport).tag)
	require.True(t, router.options.DisableCache, "a domain_resolver that allows the cache does not bring it back")
}

// A fetched ECH config is kept for the record's TTL, at most 10 minutes, then fetched again.
func TestH_ECHConfigKeptAtMostTenMinutes(t *testing.T) {
	for _, test := range []struct {
		ttl  uint32
		kept time.Duration
	}{
		{ttl: 86400, kept: 10 * time.Minute},
		{ttl: 601, kept: 10 * time.Minute},
		{ttl: 300, kept: 5 * time.Minute},
	} {
		router, client := hECHTestClient(t, test.ttl)
		require.InDelta(t, test.kept, time.Until(hECHEntry(client).expireAt), float64(time.Second), test.ttl)

		require.NoError(t, client.FetchConfig(context.Background()))
		require.Equal(t, 1, router.queries, "a fresh config is not fetched again")

		hExpireECHEntry(client)
		require.NoError(t, client.FetchConfig(context.Background()))
		require.Equal(t, 2, router.queries, "an expired config is fetched again")
	}
}

func hECHEntry(client *ECHClientConfig) echClientEntry {
	client.state.access.Lock()
	defer client.state.access.Unlock()
	return client.state.entries[client.echQueryServerName()]
}

func hExpireECHEntry(client *ECHClientConfig) {
	client.state.access.Lock()
	defer client.state.access.Unlock()
	entry := client.state.entries[client.echQueryServerName()]
	entry.expireAt = time.Now().Add(-time.Second)
	client.state.entries[client.echQueryServerName()] = entry
}

// A clone keeps the fetched config until it expires, instead of a DNS query per connection.
func TestH_ECHCloneKeepsConfig(t *testing.T) {
	router, client := hECHTestClient(t, 86400)
	clone := client.Clone().(*ECHClientConfig)
	require.NoError(t, clone.FetchConfig(context.Background()))
	require.Equal(t, 1, router.queries)
	require.InDelta(t, 10*time.Minute, time.Until(hECHEntry(clone).expireAt), float64(time.Second))
}
