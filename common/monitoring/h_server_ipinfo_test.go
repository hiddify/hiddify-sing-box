package monitoring

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

// serverManager is the outbound manager of the test with the server address of each outbound.
type serverManager struct {
	*fakeOutboundManager
	servers map[string]string
}

func (m *serverManager) ServerAddress(tag string) string { return m.servers[tag] }

func newServerTestMonitor(t *testing.T, cache adapter.CacheFile, options option.MonitoringOptions, servers map[string]string, outbounds ...adapter.Outbound) *OutboundMonitoring {
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ctx = service.ContextWithDefaultRegistry(ctx)
	ctx = pause.WithDefaultManager(ctx)
	ctx = service.ContextWith[adapter.OutboundManager](ctx, &serverManager{&fakeOutboundManager{list: outbounds}, servers})
	ctx = service.ContextWith[adapter.EndpointManager](ctx, &fakeEndpointManager{})
	if cache != nil {
		ctx = service.ContextWith[adapter.CacheFile](ctx, cache)
	}
	m, err := NewOutboundMonitoring(ctx, log.NewNOPFactory().NewLogger("monitoring"), options)
	require.NoError(t, err)
	t.Cleanup(func() { m.Close() })
	return m
}

// TestH_MonitoringServerIpInfo: a proxy's exit and its server are two places. After a working
// test, the server's IP info is looked up through the proxy, once for all the proxies of the same
// server, and kept beside the exit's; a proxy whose server is its own exit takes the exit's info
// without asking again (hiddify-app #2837: a proxy named for Sweden showed only its Dutch exit).
func TestH_MonitoringServerIpInfo(t *testing.T) {
	var serverLookups, exitAsServerLookups atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Millisecond) // a 0 ms delay would read as "not measured"
		switch {
		case r.URL.Path == "/ip": // the exit, as the proxies' custom ipinfo-url tells it
			w.Write([]byte(`{"ip":"198.51.100.7","country_code":"NL"}`))
		case strings.Contains(r.URL.Path, "203.0.113.5"): // the server, as any provider tells it
			serverLookups.Add(1)
			w.Write([]byte(`{"status":"success","query":"203.0.113.5","ip":"203.0.113.5","ipAddress":"203.0.113.5",` +
				`"country_code":"SE","countryCode":"SE","country":"SE"}`))
		case strings.Contains(r.URL.Path, "198.51.100.7"):
			exitAsServerLookups.Add(1)
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	var dialer net.Dialer
	toServer := func(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
		return dialer.DialContext(ctx, network, server.Listener.Addr().String())
	}
	a := &fakeOutbound{tag: "a", dial: toServer}
	b := &fakeOutbound{tag: "b", dial: toServer}
	direct := &fakeOutbound{tag: "direct-exit", dial: toServer}
	local := &fakeOutbound{tag: "local", dial: toServer}
	options := option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        1,
		URLs:           []string{server.URL + "/generate_204"},
		IpInfoURL:      server.URL + "/ip",
		URLTestTimeout: badoption.Duration(2 * time.Second),
	}
	cache := &fakeCache{data: map[string]*adapter.SavedBinary{}}
	servers := map[string]string{"a": "203.0.113.5", "b": "203.0.113.5", "direct-exit": "198.51.100.7", "local": "192.168.1.2"}
	m := newServerTestMonitor(t, cache, options, servers, a, b, direct, local)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	m.workerWG.Add(1)
	go m.workerLoop()

	for _, tag := range []string{"a", "b", "direct-exit", "local"} {
		require.NoError(t, m.TestNow(tag))
	}
	for _, tag := range []string{"a", "b"} {
		require.Eventually(t, func() bool {
			his := m.getUrlTest(tag)
			return his != nil && his.ServerIpInfo != nil
		}, 5*time.Second, 10*time.Millisecond, "the server of %s is looked up", tag)
		his := m.getUrlTest(tag)
		require.Equal(t, "NL", his.IpInfo.CountryCode, "the exit stays the exit")
		require.Equal(t, "SE", his.ServerIpInfo.CountryCode)
		require.Equal(t, "203.0.113.5", his.ServerIpInfo.IP)
		require.False(t, his.ServerIpInfoFromCache)
	}
	require.Equal(t, int32(1), serverLookups.Load(), "one lookup for the server both proxies share")

	require.Eventually(t, func() bool {
		his := m.getUrlTest("direct-exit")
		return his != nil && his.ServerIpInfo != nil
	}, 5*time.Second, 10*time.Millisecond)
	require.Equal(t, "NL", m.getUrlTest("direct-exit").ServerIpInfo.CountryCode, "a server that is its own exit has the exit's info")
	require.Zero(t, exitAsServerLookups.Load(), "and is not looked up again")

	require.Eventually(t, func() bool { his := m.getUrlTest("local"); return his != nil && his.IpInfo != nil }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(100 * time.Millisecond)
	require.Nil(t, m.getUrlTest("local").ServerIpInfo, "a server on the local network has no country to tell")

	// the next run shows it from the start, marked as of the last run
	require.NoError(t, m.saveHistory())
	next := newServerTestMonitor(t, cache, options, servers, a, b, direct, local)
	require.NoError(t, htest.Start(next, adapter.StartStateInitialize))
	his := next.getUrlTest("a")
	require.Equal(t, "SE", his.ServerIpInfo.CountryCode)
	require.True(t, his.ServerIpInfoFromCache)
}

// TestH_MonitoringServerIpInfoLookupOnce: those who ask while a server's lookup runs get its
// answer; a failed lookup is forgotten and asked again.
func TestH_MonitoringServerIpInfoLookupOnce(t *testing.T) {
	var s serverIpInfos
	ip := mustAddr("203.0.113.5")
	var calls atomic.Int32
	release := make(chan struct{})
	results := make(chan *ipinfo.IpInfo, 3)
	for range 3 {
		go func() {
			results <- s.lookup(context.Background(), ip, func() *ipinfo.IpInfo {
				calls.Add(1)
				<-release
				return &ipinfo.IpInfo{IP: "203.0.113.5", CountryCode: "SE"}
			})
		}()
	}
	time.Sleep(50 * time.Millisecond)
	close(release)
	for range 3 {
		require.Equal(t, "SE", (<-results).CountryCode)
	}
	require.Equal(t, int32(1), calls.Load())

	other := mustAddr("203.0.113.6")
	require.Nil(t, s.lookup(context.Background(), other, func() *ipinfo.IpInfo { return nil }))
	got := s.lookup(context.Background(), other, func() *ipinfo.IpInfo { return &ipinfo.IpInfo{CountryCode: "DE"} })
	require.Equal(t, "DE", got.CountryCode, "a failed lookup is asked again")
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// TestH_MonitoringGroupServerIpInfoOfOneMember: a group without a selection shows the delay and
// the exit of its fastest member. It kept the server of whichever member came first, so it told
// the exit of one proxy and the server of another: two countries, of a proxy that has one.
func TestH_MonitoringGroupServerIpInfoOfOneMember(t *testing.T) {
	a := &fakeOutbound{tag: "a"}
	b := &fakeOutbound{tag: "b"}
	grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"a", "b"}}
	m := newTestMonitor(t, nil, option.MonitoringOptions{}, a, b, grp)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	set := func(tag string, delay uint16, exit, server string) {
		state := m.reg().outbounds[tag]
		state.mu.Lock()
		defer state.mu.Unlock()
		state.history = adapter.URLTestHistory{
			Delay:        delay,
			Time:         time.Now(),
			IpInfo:       &ipinfo.IpInfo{IP: "198.51.100.1", CountryCode: exit},
			ServerIpInfo: &ipinfo.IpInfo{IP: "203.0.113.1", CountryCode: server},
		}
		state.from_cache = false
	}
	set("a", 300, "NL", "SE")
	set("b", 100, "DE", "FR")
	for range 50 { // the members come in the order of a map
		his := m.getUrlTest("grp")
		require.Equal(t, uint16(100), his.Delay)
		require.Equal(t, "DE", his.IpInfo.CountryCode)
		require.Equal(t, "FR", his.ServerIpInfo.CountryCode, "the server of the member whose exit it shows")
	}
}

func TestH_MonitoringSleepCancelsServerIpLookup(t *testing.T) {
	release := make(chan struct{})
	close(release)
	provider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"status":"success","query":"203.0.113.8","ip":"203.0.113.8","country_code":"SE","countryCode":"SE"}`))
	}))
	t.Cleanup(provider.Close)
	var exits, requests atomic.Int32
	server, dial := exitServer(t, release, &exits)
	out := &fakeLazy{fakeOutbound: fakeOutbound{tag: "node", dial: func(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
		if to.String() == server.Listener.Addr().String() {
			return dial(ctx, network, to)
		}
		if requests.Add(1) == 1 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		if to.Port == 443 {
			return nil, net.ErrClosed
		}
		return new(net.Dialer).DialContext(ctx, network, provider.Listener.Addr().String())
	}}}
	m := newServerTestMonitor(t, nil, exitOptions(server), map[string]string{"node": "203.0.113.8"}, out)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	require.Eventually(t, func() bool { return requests.Load() == 1 }, 2*time.Second, 5*time.Millisecond)

	m.pause.DevicePause()
	require.Eventually(t, func() bool { return !out.Loaded() }, time.Second, 5*time.Millisecond, "sleep left the server IP lookup holding the proxy")
	require.EqualValues(t, 1, requests.Load(), "another IP service was tried during sleep")

	m.pause.DeviceWake()
	require.NoError(t, m.TestNow("node"))
	require.Eventually(t, func() bool {
		info := m.OutboundHistory("node").ServerIpInfo
		return info != nil && info.IP == "203.0.113.8" && info.CountryCode == "SE"
	}, 2*time.Second, 5*time.Millisecond)
}
