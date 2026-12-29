package monitoring

import (
	"fmt"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing-box/hiddify/redact"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func startedMonitor(t *testing.T, cache adapter.CacheFile, options option.MonitoringOptions, tags ...string) *OutboundMonitoring {
	t.Helper()
	var outbounds []adapter.Outbound
	for _, tag := range tags {
		outbounds = append(outbounds, &fakeOutbound{tag: tag})
	}
	m := newTestMonitor(t, cache, options, outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	return m
}

// Running another profile saved only its own results over those of the first (hiddify-app#3149).
func TestH_AnotherProfileKeepsTheResults(t *testing.T) {
	cache := &fakeCache{data: map[string]*adapter.SavedBinary{}}
	first := startedMonitor(t, cache, option.MonitoringOptions{}, "a", "b", "never")
	setHistory(first, "a", 300, false, nil)
	setHistory(first, "b", 40, false, nil)
	setHistory(first, "never", TimeoutDelay, false, nil)
	require.NoError(t, first.saveHistory())

	second := startedMonitor(t, cache, option.MonitoringOptions{}, "c")
	setHistory(second, "c", 90, false, nil)
	require.NoError(t, second.saveHistory())

	again := startedMonitor(t, cache, option.MonitoringOptions{}, "never", "new", "a", "b")
	require.EqualValues(t, 40, again.getUrlTest("b").Delay)
	require.True(t, again.getUrlTest("b").IsFromCache)
	require.Equal(t, []string{"b", "never", "a", "new"}, again.collectCycleTargets(), "one that never worked is as an untested one")
}

// A change of profile while connected is a hot reload: no cache file in between.
func TestH_ReloadToAnotherProfileAndBackKeepsTheResults(t *testing.T) {
	cache := &fakeCache{data: map[string]*adapter.SavedBinary{}}
	m := startedMonitor(t, cache, option.MonitoringOptions{}, "a")
	setHistory(m, "a", 40, false, nil)
	carried := true
	m.reg().outbounds["a"].history.IPv6 = &carried

	first := m.reg()
	empty := newMonitoringRegistry()
	m.registry.Store(empty)
	m.rememberRemoved(first, empty)
	require.True(t, m.cacheDirty.Load())
	require.NoError(t, m.saveHistory())
	require.EqualValues(t, 40, startedMonitor(t, cache, option.MonitoringOptions{}, "a").getUrlTest("a").Delay, "saved while another profile runs")

	require.NoError(t, m.Reload())
	require.EqualValues(t, 40, m.getUrlTest("a").Delay)
	require.True(t, m.getUrlTest("a").IsFromCache)
	require.True(t, m.getUrlTest("a").IPv6FromCache)
	require.True(t, m.knowsIPv6("a"))
	require.Empty(t, m.remembered.results, "the running ones are saved from their state")
}

func TestH_RememberedResultsAreLimitedToTheNewest(t *testing.T) {
	results := make(map[string]adapter.URLTestHistory)
	for i := range 10 {
		results[fmt.Sprint(i)] = adapter.URLTestHistory{Delay: 10, Time: time.Unix(int64(i), 0)}
	}
	r := newRememberedResults(2)
	r.add(results)
	require.Len(t, r.results, 2)
	require.Contains(t, r.results, hiddenKey("9"))
	require.Contains(t, r.results, hiddenKey("8"))
	none := newRememberedResults(-1)
	none.add(results)
	require.Empty(t, none.results)
}

// After an outage every member has failed: the ones that worked before are tested first.
func TestH_CycleTestsTheOnesThatWorkedFirstAmongTheFailed(t *testing.T) {
	m := startedMonitor(t, nil, option.MonitoringOptions{}, "dead", "slow", "fast")
	for tag, good := range map[string]uint16{"dead": 0, "slow": 300, "fast": 40} {
		setHistory(m, tag, TimeoutDelay, false, nil)
		m.reg().outbounds[tag].history.LastGood = good
	}
	require.Equal(t, []string{"fast", "slow", "dead"}, m.collectCycleTargets())
}

// The profile of the remembered results may be deleted, and a running one may be encrypted: the cache file
// does not tell their servers.
func TestH_SavedResultsDoNotTellTheServers(t *testing.T) {
	result := func(m *OutboundMonitoring, tag string) {
		setHistory(m, tag, 40, false, nil)
		history := &m.reg().outbounds[tag].history
		history.IpInfo = &ipinfo.IpInfo{IP: "192.0.2.1", CountryCode: "DE", City: "Berlin"}
		history.ServerIpInfo = &ipinfo.IpInfo{IP: "192.0.2.2", CountryCode: "NL"}
	}
	saved := func(cache *fakeCache) string { return string(cache.data["outbound_monitoring_history"].Content) }

	cache := &fakeCache{data: map[string]*adapter.SavedBinary{}}
	first := startedMonitor(t, cache, option.MonitoringOptions{}, "private server")
	result(first, "private server")
	require.NoError(t, first.saveHistory())
	require.Contains(t, saved(cache), "192.0.2.1", "of the profile that runs")
	second := startedMonitor(t, cache, option.MonitoringOptions{}, "c")
	require.NoError(t, second.saveHistory())
	for _, secret := range []string{"private server", "192.0.2", "Berlin"} {
		require.NotContains(t, saved(cache), secret)
	}

	redact.Set(redact.New(nil))
	defer redact.Set(nil)
	encrypted := startedMonitor(t, cache, option.MonitoringOptions{}, "private server")
	require.EqualValues(t, 40, encrypted.getUrlTest("private server").Delay)
	require.Equal(t, "DE", encrypted.getUrlTest("private server").IpInfo.CountryCode)
	result(encrypted, "private server")
	require.NoError(t, encrypted.saveHistory())
	for _, secret := range []string{"private server", "192.0.2", "Berlin"} {
		require.NotContains(t, saved(cache), secret)
	}
	again := startedMonitor(t, cache, option.MonitoringOptions{}, "private server")
	require.EqualValues(t, 40, again.getUrlTest("private server").Delay)
	require.True(t, again.getUrlTest("private server").IsFromCache)
}
