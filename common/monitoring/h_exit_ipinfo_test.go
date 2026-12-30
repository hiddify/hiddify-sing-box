package monitoring

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// exitServer answers the URL test at once and the exit's IP lookup (/ip) when release is closed;
// every other IP service it is asked as is unknown to it. lookups counts the /ip requests.
func exitServer(t *testing.T, release <-chan struct{}, lookups *atomic.Int32) (*httptest.Server, func(context.Context, string, M.Socksaddr) (net.Conn, error)) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Millisecond) // a 0 ms delay would read as "not measured"
		switch r.URL.Path {
		case "/ip":
			lookups.Add(1)
			select {
			case <-release:
				w.Write([]byte(`{"ip":"203.0.113.7","country_code":"DE"}`))
			case <-r.Context().Done():
			}
		case "/generate_204":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	var dialer net.Dialer
	return server, func(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
		return dialer.DialContext(ctx, network, server.Listener.Addr().String())
	}
}

func exitOptions(server *httptest.Server) option.MonitoringOptions {
	return option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        1,
		URLs:           []string{server.URL + "/generate_204"},
		IpInfoURL:      server.URL + "/ip",
		URLTestTimeout: badoption.Duration(5 * time.Second),
	}
}

// TestH_MonitoringIpLookupApartFromTheTest: the test of a proxy ends when its URL test answers;
// the lookup of its exit's IP goes on apart from it, and its answer reaches the proxy's result
// later. The lookup ran inside the test, so the test's worker and its result waited up to the
// URL test's timeout again for it (hiddify-core #202).
func TestH_MonitoringIpLookupApartFromTheTest(t *testing.T) {
	release := make(chan struct{})
	var lookups atomic.Int32
	server, dial := exitServer(t, release, &lookups)
	cache := &fakeCache{data: map[string]*adapter.SavedBinary{}}
	out := &fakeLazy{fakeOutbound: fakeOutbound{tag: "node", dial: dial}}
	m := newTestMonitor(t, cache, exitOptions(server), out)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))

	start := time.Now()
	his, err := m.tester(context.Background(), "node", nil, false, false)
	require.NoError(t, err)
	require.Less(t, time.Since(start), 2*time.Second, "the test waited for the IP lookup")
	require.Less(t, his.Delay, TimeoutDelay)
	require.Nil(t, his.IpInfo, "the result does not wait for the lookup")
	require.EqualValues(t, 1, out.held.Load(), "the lookup holds the lazy outbound in the test's place")
	require.EqualValues(t, 1, out.peak.Load(), "one hold, handed over from the test to the lookup")

	// tests that answer while it runs start no second lookup
	for i := 0; i < 2; i++ {
		_, err = m.tester(context.Background(), "node", nil, false, false)
		require.NoError(t, err)
	}
	require.Eventually(t, func() bool { return lookups.Load() >= 1 }, 2*time.Second, 5*time.Millisecond)

	close(release)
	require.Eventually(t, func() bool {
		his := m.getUrlTest("node")
		return his.IpInfo != nil && his.IpInfo.CountryCode == "DE" && !his.IpInfoFromCache
	}, 5*time.Second, 10*time.Millisecond, "the IP never reached the proxy's result")
	require.Eventually(t, func() bool { return out.held.Load() == 0 }, 2*time.Second, 5*time.Millisecond, "the lookup let it go")
	require.EqualValues(t, 1, lookups.Load(), "one lookup per proxy at a time")
	require.Eventually(t, func() bool {
		return cache.LoadBinary("outbound_monitoring_history") != nil
	}, 2*time.Second, 5*time.Millisecond, "the IP learned after the test is saved to the cache")
	stored := m.history.LoadURLTestHistory("node")
	require.NotNil(t, stored)
	require.NotNil(t, stored.IpInfo, "the history storage has the IP too")

	// known in this run: not looked up again
	_, err = m.tester(context.Background(), "node", nil, false, false)
	require.NoError(t, err)
	time.Sleep(100 * time.Millisecond)
	require.EqualValues(t, 1, lookups.Load(), "a proxy whose IP is known was looked up again")
	require.EqualValues(t, 0, out.held.Load(), "the test let it go: no lookup took its hold")
}

// TestH_MonitoringFailedTestStartsNoIpLookup: only a proxy that answered is looked up.
func TestH_MonitoringFailedTestStartsNoIpLookup(t *testing.T) {
	release := make(chan struct{})
	close(release)
	var lookups atomic.Int32
	server, _ := exitServer(t, release, &lookups)
	out := &fakeOutbound{tag: "node", dial: func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		return nil, context.DeadlineExceeded
	}}
	m := newTestMonitor(t, nil, exitOptions(server), out)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	his, err := m.tester(context.Background(), "node", nil, false, false)
	require.Error(t, err)
	require.Equal(t, TimeoutDelay, his.Delay)
	time.Sleep(100 * time.Millisecond)
	require.Zero(t, lookups.Load())
	_, looking := m.ipLookingUp.Load(out)
	require.False(t, looking)
}

// TestH_MonitoringLateIpOfAReplacedOutboundDropped: a lookup that answers after a hot reload
// replaced its outbound tells of the old one's exit, and is not written to the new one.
func TestH_MonitoringLateIpOfAReplacedOutboundDropped(t *testing.T) {
	old := &fakeOutbound{tag: "node"}
	m := newTestMonitor(t, nil, option.MonitoringOptions{Interval: badoption.Duration(time.Hour)}, old)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	previous := &outboundState{outbound: &fakeOutbound{tag: "node"}}
	m.recordExitIpInfo(t.Context(), "node", previous, &ipinfo.IpInfo{IP: "198.51.100.9", CountryCode: "FR"})
	require.Nil(t, m.getUrlTest("node").IpInfo, "the answer of a replaced outbound was written to the new one")

	m.recordExitIpInfo(t.Context(), "node", m.reg().outbounds["node"], &ipinfo.IpInfo{IP: "203.0.113.7", CountryCode: "DE"})
	require.Equal(t, "DE", m.getUrlTest("node").IpInfo.CountryCode)
}

// TestH_MonitoringWaitingIpLookupsHoldNothing: a long list answers its tests much faster than its
// exits are looked up. A lookup that waits for a slot holds neither its outbound nor a goroutine,
// and still runs in the end. Each held its outbound, and with a list of 1500 servers their open
// connections took the iOS extension over its 50 MB.
func TestH_MonitoringWaitingIpLookupsHoldNothing(t *testing.T) {
	const proxies = 40
	release := make(chan struct{})
	var lookups atomic.Int32
	server, dial := exitServer(t, release, &lookups)
	var outbounds []adapter.Outbound
	var lazy []*fakeLazy
	for i := range proxies {
		out := &fakeLazy{fakeOutbound: fakeOutbound{tag: fmt.Sprint("node", i), dial: dial}}
		lazy, outbounds = append(lazy, out), append(outbounds, out)
	}
	m := newTestMonitor(t, nil, exitOptions(server), outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	for _, out := range lazy {
		_, err := m.tester(context.Background(), out.tag, nil, false, false)
		require.NoError(t, err)
	}
	var held int32
	for _, out := range lazy {
		held += out.held.Load()
	}
	require.EqualValues(t, ipLookupSlots, held, "only the running lookups hold their outbounds")

	close(release)
	for _, out := range lazy {
		require.Eventually(t, func() bool {
			his := m.getUrlTest(out.tag)
			return his.IpInfo != nil && his.IpInfo.CountryCode == "DE" && out.held.Load() == 0
		}, 5*time.Second, 5*time.Millisecond, "a lookup that waited never ran, or never let go: "+out.tag)
	}
	require.EqualValues(t, proxies, lookups.Load(), "one lookup each")
	require.Eventually(t, func() bool { return len(m.ipLookups) == 0 }, time.Second, 5*time.Millisecond, "a slot was not freed")
}

// TestH_MonitoringSilentIpServiceDoesNotEndTheLookup: an IP service that never answers takes the
// time of one URL test, not of the whole lookup; the next service tells the exit (hiddify-app
// #3115).
func TestH_MonitoringSilentIpServiceDoesNotEndTheLookup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ip" {
			<-r.Context().Done()
			return
		}
		w.Write([]byte(`{"ip":"203.0.113.7","query":"203.0.113.7","country_code":"DE","countryCode":"DE"}`))
	}))
	t.Cleanup(server.Close)
	var dialer net.Dialer
	out := &fakeOutbound{tag: "node", dial: func(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
		if to.Port == 443 {
			return nil, net.ErrClosed // TLS services: refused at once
		}
		return dialer.DialContext(ctx, network, server.Listener.Addr().String())
	}}
	options := exitOptions(server)
	options.URLTestTimeout = badoption.Duration(300 * time.Millisecond)
	m := newTestMonitor(t, nil, options, out)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	info := m.lookUpExit(t.Context(), "node", m.reg().outbounds["node"])
	require.NotNil(t, info, "the silent service ended the lookup")
}

func TestH_MonitoringSleepCancelsIpLookup(t *testing.T) {
	release := make(chan struct{})
	var lookups, dials atomic.Int32
	server, dial := exitServer(t, release, &lookups)
	out := &fakeLazy{fakeOutbound: fakeOutbound{tag: "node", dial: func(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
		dials.Add(1)
		return dial(ctx, network, to)
	}}}
	cache := &fakeCache{data: map[string]*adapter.SavedBinary{}}
	previous := newTestMonitor(t, cache, exitOptions(server), out)
	require.NoError(t, htest.Start(previous, adapter.StartStateInitialize))
	setHistory(previous, "node", 77, false, &ipinfo.IpInfo{IP: "198.51.100.7", CountryCode: "NL"})
	require.NoError(t, previous.saveHistory())
	m := newServerTestMonitor(t, cache, exitOptions(server), map[string]string{"node": "203.0.113.7"}, out)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	require.Eventually(t, func() bool { return lookups.Load() == 1 }, 2*time.Second, 5*time.Millisecond)

	m.pause.DevicePause()
	require.Eventually(t, func() bool { return !out.Loaded() }, time.Second, 5*time.Millisecond, "sleep left the IP lookup holding the proxy")
	require.EqualValues(t, 2, dials.Load(), "only the URL test and the first IP request")
	cached := m.OutboundHistory("node")
	require.True(t, cached.IpInfoFromCache)
	require.Equal(t, "198.51.100.7", cached.IpInfo.IP)

	close(release)
	m.pause.DeviceWake()
	require.NoError(t, m.TestNow("node"))
	require.Eventually(t, func() bool {
		his := m.OutboundHistory("node")
		return lookups.Load() == 2 && !out.Loaded() && !his.IpInfoFromCache && his.IpInfo != nil && his.IpInfo.IP == "203.0.113.7" && his.IpInfo.CountryCode == "DE"
	}, 2*time.Second, 5*time.Millisecond, "the next test did not retry the cancelled lookup")
}

func TestH_MonitoringWakeBeforeIpLookupsRelease(t *testing.T) {
	ready := make(chan struct{})
	close(ready)
	var answers atomic.Int32
	server, dial := exitServer(t, ready, &answers)
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	defer unblock()
	var outbounds []adapter.Outbound
	var blocked atomic.Int32
	var retry atomic.Pointer[fakeLazy]
	var nodes []*fakeLazy
	for i := 0; i < ipLookupSlots+1; i++ {
		out := &fakeLazy{fakeOutbound: fakeOutbound{tag: fmt.Sprint("node", i)}}
		var dials atomic.Int32
		out.dial = func(ctx context.Context, network string, to M.Socksaddr) (net.Conn, error) {
			if dials.Add(1) == 2 && blocked.Add(1) <= ipLookupSlots {
				retry.Store(out)
				<-ctx.Done()
				<-release // the old dial is still unwinding when the device wakes
				return nil, ctx.Err()
			}
			return dial(ctx, network, to)
		}
		nodes = append(nodes, out)
		outbounds = append(outbounds, out)
	}
	m := newTestMonitor(t, nil, exitOptions(server), outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	require.Eventually(t, func() bool {
		held := 0
		for _, out := range nodes {
			if out.Loaded() {
				held++
			}
			if his := m.OutboundHistory(out.Tag()); his == nil || !Worked(his.Delay, his.IsFromCache) {
				return false
			}
		}
		return held == ipLookupSlots && blocked.Load() == ipLookupSlots && retry.Load() != nil
	}, 2*time.Second, 5*time.Millisecond)

	m.pause.DevicePause()
	m.pause.DeviceWake()
	tag := retry.Load().Tag()
	require.NoError(t, m.TestNow(tag))
	require.Eventually(t, func() bool { return retry.Load().peak.Load() > 1 && retry.Load().held.Load() == 1 }, time.Second, 5*time.Millisecond)
	unblock()
	require.Eventually(t, func() bool {
		for _, out := range nodes {
			if out.Loaded() {
				return false
			}
		}
		his := m.OutboundHistory(tag)
		return his.IpInfo != nil && his.IpInfo.IP == "203.0.113.7" && his.IpInfo.CountryCode == "DE"
	}, 2*time.Second, 5*time.Millisecond, "the fresh test lost its lookup")
	require.EqualValues(t, ipLookupSlots, blocked.Load(), "a pre-sleep queue entry ran after wake")
	require.EqualValues(t, 1, answers.Load())
}
