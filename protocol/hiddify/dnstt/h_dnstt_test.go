package dnstt

import (
	"context"
	"encoding/base32"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	dnstt "github.com/net2share/vaydns/client"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dnspool"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/stretchr/testify/require"
)

const testPubKey = "0000000000000000000000000000000000000000000000000000000000000000"

func validOptions() option.DnsttOptions {
	return option.DnsttOptions{
		PublicKey: testPubKey,
		Domain:    "t.example.com",
		Resolvers: []string{"127.0.0.1:53"},
	}
}

func newTestOutbound(t *testing.T, options option.DnsttOptions) *Outbound {
	out, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "dnstt-out", options)
	require.NoError(t, err)
	t.Cleanup(func() { out.(*Outbound).Close() })
	return out.(*Outbound)
}

func TestH_DnsttGetResolver(t *testing.T) {
	t.Parallel()
	timeout := badoption.Duration(3 * time.Second)
	workers := 7
	options := option.DnsttOptions{
		UdpAcceptErrors:   true,
		UdpSharedSocket:   true,
		UdpTimeout:        &timeout,
		UdpWorkers:        &workers,
		UTLSClientHelloID: "firefox",
	}
	for address, want := range map[string]dnstt.Resolver{
		"8.8.8.8:53":                    {ResolverType: dnstt.ResolverTypeUDP, ResolverAddr: "8.8.8.8:53"},
		"9.9.9.9":                       {ResolverType: dnstt.ResolverTypeUDP, ResolverAddr: "9.9.9.9:53"},
		"2620:fe::fe":                   {ResolverType: dnstt.ResolverTypeUDP, ResolverAddr: "[2620:fe::fe]:53"},
		"https://dns.example/dns-query": {ResolverType: dnstt.ResolverTypeDOH, ResolverAddr: "https://dns.example/dns-query"},
		"dot://1.1.1.1:853":             {ResolverType: dnstt.ResolverTypeDOT, ResolverAddr: "1.1.1.1:853"},
		"dot://9.9.9.9":                 {ResolverType: dnstt.ResolverTypeDOT, ResolverAddr: "9.9.9.9:853"},
	} {
		resolver, err := getResolver(options, address)
		require.NoError(t, err)
		require.Equal(t, want.ResolverType, resolver.ResolverType, address)
		require.Equal(t, want.ResolverAddr, resolver.ResolverAddr)
		require.True(t, resolver.UDPAcceptErrors)
		require.True(t, resolver.UDPSharedSocket)
		require.Equal(t, 3*time.Second, resolver.UDPTimeout)
		require.Equal(t, 7, resolver.UDPWorkers)
		require.NotNil(t, resolver.UTLSClientHelloID)
	}
	resolver, err := getResolver(options, "tcp://9.9.9.9")
	require.NoError(t, err)
	require.Empty(t, resolver.ResolverType, "only the pool can use it")
	resolver, err = getResolver(option.DnsttOptions{}, "9.9.9.9")
	require.NoError(t, err)
	require.Nil(t, resolver.UTLSClientHelloID)
	require.False(t, resolver.UDPSharedSocket)

	_, err = getConfigResolvers(option.DnsttOptions{Resolvers: []string{"quic://9.9.9.9"}})
	require.ErrorContains(t, err, "invalid resolver address")
}

func TestH_DnsttAutoResolvers(t *testing.T) {
	t.Parallel()
	for _, auto := range []string{"auto", ""} {
		candidates, err := getConfigResolvers(option.DnsttOptions{Resolvers: []string{auto, "4.4.4.4:53"}})
		require.NoError(t, err)
		require.Greater(t, len(candidates), 10000)
		require.True(t, candidates[0].Auto)
		require.Equal(t, dnspool.Candidate{Address: "4.4.4.4:53"}, candidates[len(candidates)-1])
	}
}

// The test query looks like the tunnel's own longest one, in both wire formats.
func TestH_DnsttPollQuery(t *testing.T) {
	t.Parallel()
	for _, compat := range []bool{false, true} {
		options := validOptions()
		options.DnsttCompat, options.RecordType = compat, "cname"
		queries, err := pollQueries(options)
		require.NoError(t, err)
		require.Len(t, queries, 2)
		query := queries[0]
		typeWanted := uint16(5)
		if compat {
			typeWanted = 16 // dnstt knows only TXT
		}
		require.Equal(t, typeWanted, query.Question[0].Qtype)
		name := strings.TrimSuffix(query.Question[0].Name, ".t.example.com.")
		limit, idSize := 101, 2
		if compat {
			limit, idSize = 253, 8
		}
		require.LessOrEqual(t, len(query.Question[0].Name)-1, limit)
		require.Greater(t, len(query.Question[0].Name), limit-4)
		payload, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(strings.ToUpper(strings.ReplaceAll(name, ".", "")))
		require.NoError(t, err)
		require.Greater(t, int(payload[idSize]), len(payload), "it holds no packet")
	}
}

func TestH_DnsttNewOutboundValidation(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name    string
		mutate  func(o *option.DnsttOptions)
		wantErr string
	}{
		{"no resolvers", func(o *option.DnsttOptions) { o.Resolvers = nil }, "at least one resolver"},
		{"no public key", func(o *option.DnsttOptions) { o.PublicKey = "" }, "public key is required"},
		{"no domain", func(o *option.DnsttOptions) { o.Domain = "" }, "domain is required"},
	}
	for _, tc := range cases {
		options := validOptions()
		tc.mutate(&options)
		_, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "dnstt-out", options)
		require.ErrorContains(t, err, tc.wantErr, tc.name)
	}
}

func TestH_DnsttNewOutboundDefaults(t *testing.T) {
	t.Parallel()
	out := newTestOutbound(t, validOptions())
	require.Equal(t, C.TypeDNSTT, out.Type())
	require.Equal(t, []string{N.NetworkTCP}, out.Network())
	require.Equal(t, "txt", out.options.RecordType)
	require.Len(t, out.candidateResolvers, 1)
	require.NotNil(t, out.pool, "the pool carries the queries by default")

	options := validOptions()
	options.SmartPool = &option.SmartPoolOptions{}
	out = newTestOutbound(t, options)
	require.Nil(t, out.pool)
	require.Empty(t, out.resolvers)
	require.Empty(t, out.tunnels)
	for name, pooled := range map[string]bool{"9.9.9.9": false, "dot://9.9.9.9": true, "https://dns.example/dns-query": true, "tcp://9.9.9.9": true} {
		for _, single := range []bool{false, true} {
			options.Resolvers, options.SingleResolver = []string{name}, single
			require.Equal(t, pooled, newTestOutbound(t, options).pool != nil, name)
		}
	}
	options.Resolvers, options.SmartPool = []string{"9.9.9.9"}, nil
	require.Nil(t, newTestOutbound(t, options).pool, "single-resolver: a tunnel for each")

	options = validOptions()
	options.RecordType = "cname"
	options.PreTestRecordType = "aaaa"
	options.PreTestDomain = "probe.example"
	out = newTestOutbound(t, options)
	require.Equal(t, "cname", out.options.RecordType)
	require.Equal(t, "aaaa", out.options.PreTestRecordType)
	require.Equal(t, "probe.example", out.options.PreTestDomain)
}

func TestH_DnsttNotStarted(t *testing.T) {
	t.Parallel()
	out := newTestOutbound(t, validOptions())
	require.False(t, adapter.IsReady(out))
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := out.DialContext(canceled, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:80"))
	require.ErrorIs(t, err, context.Canceled, "a connection waits for a resolver, as long as its context lives")
	_, err = out.ListenPacket(canceled, M.ParseSocksaddr("1.1.1.1:53"))
	require.ErrorIs(t, err, context.Canceled)

	require.Equal(t, "DNSTT", adapter.DisplayType(out), "the status is shown on its own")
	out.ready.set(stateFailed)
	require.Equal(t, adapter.StatusFailed, out.Status())
	require.Regexp(t, `^DNSTT: none of the \d+ resolvers passed the test$`, adapter.DisplayType(out), "a failed one says why")
	_, err = out.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:80"))
	require.ErrorContains(t, err, "resolvers passed the test", "a failed one fails at once, saying why")
	out.ready.set(stateReady)
	for _, resolver := range []string{"1.1.1.1", "8.8.8.8", "9.9.9.9"} {
		require.NoError(t, out.pool.Add(resolver))
	}
	require.True(t, adapter.IsReady(out))
	require.Equal(t, "DNSTT · 3 resolvers", adapter.DisplayType(out))
	require.NoError(t, adapter.StatusError(out))

	_, err = out.ListenPacket(context.Background(), M.ParseSocksaddr("1.1.1.1:53"))
	require.ErrorContains(t, err, "UoT is not enabled")
}

func TestH_DnsttSmartPool(t *testing.T) {
	t.Parallel()
	options := validOptions()
	options.SmartPool = &option.SmartPoolOptions{Enabled: true, LoadBalance: "lowest_latency"}
	out := newTestOutbound(t, options)
	require.NotNil(t, out.pool)
	require.Len(t, out.resolvers, 1)
	require.Len(t, out.tunnels, 1)
	require.Nil(t, out.tunnels[0])
	require.Equal(t, dnstt.ResolverTypeUDP, out.resolvers[0].ResolverType)
	host, _, err := net.SplitHostPort(out.resolvers[0].ResolverAddr)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1", host)
	require.NoError(t, out.Close())
}

type memoryCache struct {
	adapter.CacheFile
	mu   sync.Mutex
	data map[string]*adapter.SavedBinary
}

func (c *memoryCache) LoadBinary(tag string) *adapter.SavedBinary {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.data[tag]
}

func (c *memoryCache) SaveBinary(tag string, set *adapter.SavedBinary) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.data[tag] = set
	return nil
}

func TestH_DnsttHistoryPersistence(t *testing.T) {
	t.Parallel()
	out := newTestOutbound(t, validOptions())
	require.Empty(t, out.loadHistory().ResolverRate)
	out.saveHistory(&dnspool.History{ResolverRate: map[string]int{"x": 1}})

	cache := &memoryCache{data: map[string]*adapter.SavedBinary{}}
	out.cache = cache
	require.Empty(t, out.loadHistory().ResolverRate)
	out.saveHistory(&dnspool.History{ResolverRate: map[string]int{"1.1.1.1:53": 5, "9.9.9.9:53": -3}})
	require.Contains(t, cache.data, "dnstt_resolverstxt")
	require.Equal(t, map[string]int{"1.1.1.1:53": 5, "9.9.9.9:53": -3}, out.loadHistory().ResolverRate)

	cache.data["dnstt_resolverstxt"] = &adapter.SavedBinary{Content: []byte("{not json")}
	require.NotNil(t, out.loadHistory().ResolverRate)

	other := newTestOutbound(t, func() option.DnsttOptions { o := validOptions(); o.RecordType = "cname"; return o }())
	other.cache = cache
	require.Empty(t, other.loadHistory().ResolverRate)
}

func TestH_DnsttCreateTunnelInvalidServer(t *testing.T) {
	t.Parallel()
	options := validOptions()
	options.PublicKey = "not-hex"
	_, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "dnstt-out", options)
	require.ErrorContains(t, err, "invalid tunnel server", "a key that cannot be read fails the outbound, not each connection")
}

// record-type reaches the tunnel; it was only used to name the saved resolver list
func TestH_DnsttRecordType(t *testing.T) {
	tServer, err := newTunnelServer(option.DnsttOptions{Domain: "t.example.com", PublicKey: testPubKey, RecordType: "cname"})
	require.NoError(t, err)
	require.Equal(t, "cname", tServer.RecordType)
}

// the resolver sockets VayDNS opens get the dialer's socket control, so bind_interface and the
// platform's protect apply to them
func TestH_DnsttResolverSocketControl(t *testing.T) {
	options := validOptions()
	options.BindInterface = "lo0"
	require.NotNil(t, newTestOutbound(t, options).dialerControl)
}
