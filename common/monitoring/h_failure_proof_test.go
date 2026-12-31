package monitoring

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// directOutbound is a fakeOutbound of the type direct.
type directOutbound struct{ *fakeOutbound }

func (directOutbound) Type() string { return C.TypeDirect }

// proofMonitor is a started monitor (without its first cycle) of "proxy" and "other", which both
// answer the URL test, and answered it a minute ago; a site opens through one while its bool is
// true. direct makes "other" a direct outbound.
func proofMonitor(t *testing.T, direct bool) (m *OutboundMonitoring, testHost string, proxy, other, tests *atomic.Bool) {
	m, testHost, proxy, other, tests, _ = proofMonitorOffline(t, direct)
	return
}

// proofMonitorOffline is proofMonitor whose outbounds reach nothing while offline is true.
func proofMonitorOffline(t *testing.T, direct bool) (m *OutboundMonitoring, testHost string, proxy, other, tests, offline *atomic.Bool) {
	link, addr := noContentServer(t)
	parsed, err := url.Parse(link)
	require.NoError(t, err)
	proxy, other, tests, offline = &atomic.Bool{}, &atomic.Bool{}, &atomic.Bool{}, &atomic.Bool{}
	outbound := func(tag string, sites *atomic.Bool) *fakeOutbound {
		urlTest := dialTo(addr, func(context.Context) error {
			if tag == "proxy" {
				tests.Store(true)
			}
			time.Sleep(10 * time.Millisecond) // a delay above 0 ms: 0 is untested
			if offline.Load() {
				return errRefused
			}
			return nil
		})
		return &fakeOutbound{tag: tag, dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			if destination.Port == 443 { // a site: any address, played by the test server
				if !sites.Load() {
					return nil, errRefused
				}
				var dialer net.Dialer
				return dialer.DialContext(ctx, network, addr.String())
			}
			return urlTest(ctx, network, destination)
		}}
	}
	var second adapter.Outbound = outbound("other", other)
	if direct {
		second = directOutbound{outbound("other", other)}
	}
	m = newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:     badoption.Duration(time.Hour),
		URLs:         []string{link},
		FailureCheck: &option.FailureCheckOptions{},
	}, outbound("proxy", proxy), second, &fakeGroup{fakeOutbound: fakeOutbound{tag: "select"}, all: []string{"proxy", "other"}})
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	m.access.Lock()
	m.started = true
	m.access.Unlock()
	for _, state := range m.reg().outbounds {
		state.mu.Lock()
		state.history = adapter.URLTestHistory{Delay: 120, Time: time.Now().Add(-time.Minute)}
		state.mu.Unlock()
	}
	return m, parsed.Hostname(), proxy, other, tests, offline
}

// failNewSites fails sites that never answered.
func failNewSites(m *OutboundMonitoring, sites int) {
	for i := range sites {
		failNewSite(m, fmt.Sprint("new", i, ".example"), "select")
	}
}

// failNewSite fails a site that the rules send to route.
func failNewSite(m *OutboundMonitoring, site string, route string) {
	m.ObserveRoute(site, route)
	m.ObserveDial("proxy", site, errRefused)
}

func testedAgain(t *testing.T, m *OutboundMonitoring, tests *atomic.Bool) {
	require.Eventually(t, func() bool {
		state := m.reg().outbounds["proxy"]
		state.mu.Lock()
		defer state.mu.Unlock()
		return tests.Load() && !state.testing && !state.priorityQueued
	}, 5*time.Second, 5*time.Millisecond)
}

// A server that answers its ping and carries no site, from the start: no site ever answered, so
// none said it is down, and it stayed selected. The sites answer through another outbound, so it
// is failed, and no later ping brings it back until it carries one of them.
func TestH_FailureCheckFindsAServerBadFromTheStart(t *testing.T) {
	m, testHost, proxy, other, tests := proofMonitor(t, false)
	other.Store(true)

	failNewSites(m, 3)
	m.ObserveDial("proxy", testHost, nil) // the apps' own connection check: no more than the ping
	require.False(t, tests.Load())
	failNewSites(m, defaultFailureCheckFailures)
	require.False(t, isTentative(m), "not marked before the comparison")
	testedAgain(t, m, tests)
	require.Equal(t, TimeoutDelay, lastResult(m).Delay)
	require.Contains(t, lastResult(m).Error, "answers through other")

	retest := func(staged bool) {
		tests.Store(false)
		require.True(t, m.enqueueTask(&testTask{outboundTag: "proxy", cycleID: m.cycleSeq.Add(1), priority: true, staged: staged}))
		testedAgain(t, m, tests)
	}
	for _, staged := range []bool{false, true} {
		retest(staged)
		require.Equal(t, TimeoutDelay, lastResult(m).Delay, "its ping answers, its sites still do not")
	}
	proxy.Store(true)
	retest(false)
	require.Less(t, lastResult(m).Delay, TimeoutDelay, "it carries them now")
	require.Nil(t, m.reg().outbounds["proxy"].failedSites.Load())
}

// Sites that answer nowhere are down or blocked themselves: the outbound is kept.
func TestH_FailureCheckKeepsAnOutboundWhoseSitesAreDown(t *testing.T) {
	m, _, _, _, tests := proofMonitor(t, false)
	failNewSites(m, defaultFailureCheckFailures)
	testedAgain(t, m, tests)
	require.Less(t, lastResult(m).Delay, TimeoutDelay)
	require.Nil(t, m.reg().outbounds["proxy"].failedSites.Load())
}

// A direct outbound proves nothing: a site may answer it and no proxy.
func TestH_FailureCheckDoesNotCompareWithDirect(t *testing.T) {
	m, _, _, other, tests := proofMonitor(t, true)
	other.Store(true)
	failNewSites(m, defaultFailureCheckFailures)
	time.Sleep(200 * time.Millisecond)
	require.False(t, tests.Load(), "nothing to compare with: not tested")
	require.Equal(t, uint16(120), lastResult(m).Delay)
}

// Through a server that carries nothing no name is resolved either, so the apps open no connection
// that could fail: the lookups that got no answer count, by the group's selected member.
func TestH_FailureCheckCountsLookups(t *testing.T) {
	m, testHost, _, other, tests := proofMonitor(t, false)
	other.Store(true)
	for i := range defaultFailureCheckFailures {
		m.ObserveRoute(fmt.Sprint("name", i, ".example"), "select")
		m.ObserveRoute("same.example", "select")
	}
	for range 2 * defaultFailureCheckFailures {
		m.ObserveLookupFailure("proxy", testHost, context.DeadlineExceeded)
		m.ObserveLookupFailure("proxy", "same.example", context.DeadlineExceeded)
		m.ObserveLookupFailure("not-there", "x.example", context.DeadlineExceeded)
	}
	require.False(t, tests.Load())
	for i := range defaultFailureCheckFailures {
		m.ObserveLookupFailure("proxy", fmt.Sprint("name", i, ".example"), context.DeadlineExceeded)
	}
	testedAgain(t, m, tests)
	require.Equal(t, TimeoutDelay, lastResult(m).Delay)
	require.Contains(t, lastResult(m).Error, "answers through other")
}

// Without a signal everything fails, through every outbound: that is no outbound's failure, and
// marking them one after the other left none to use once the signal was back.
func TestH_FailureCheckSaysNothingOffline(t *testing.T) {
	m, _, _, _, tests, offline := proofMonitorOffline(t, false)
	offline.Store(true)
	before := lastResult(m)
	failNewSites(m, defaultFailureCheckFailures)
	testedAgain(t, m, tests)
	require.Equal(t, before, lastResult(m))
	require.False(t, isTentative(m))

	tests.Store(false)
	failNewSites(m, 2*defaultFailureCheckFailures)
	time.Sleep(100 * time.Millisecond)
	require.False(t, tests.Load(), "not again within min_interval")
}

// A ping that answered a moment ago says nothing of the sites: the outbound is tested with them all
// the same, once retest_gap has passed, and keeps its result until then.
func TestH_FailureCheckWaitsAfterAPing(t *testing.T) {
	m, _, _, other, tests := proofMonitor(t, false)
	other.Store(true)
	state := m.reg().outbounds["proxy"]
	state.mu.Lock()
	state.history.Time = time.Now()
	state.testedAt = time.Now()
	m.retestGap = 300 * time.Millisecond
	state.mu.Unlock()
	failSites(m, defaultFailureCheckFailures, errRefused)
	time.Sleep(100 * time.Millisecond)
	require.False(t, tests.Load(), "not yet")
	require.Equal(t, uint16(120), lastResult(m).Delay)
	testedAgain(t, m, tests)
	require.Equal(t, TimeoutDelay, lastResult(m).Delay)
}

// What the user sends direct is not opened through a proxy: sites that fail directly say nothing of
// a server, so direct is not checked.
func TestH_FailureCheckLeavesDirectAlone(t *testing.T) {
	m, _, proxy, _, _ := proofMonitor(t, true)
	proxy.Store(true)
	var asked atomic.Int32
	through := m.reg().outbounds["proxy"].outbound.(*fakeOutbound)
	dial := through.dial
	through.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		asked.Add(1)
		return dial(ctx, network, destination)
	}
	for i := range 2 * defaultFailureCheckFailures {
		m.ObserveRoute(fmt.Sprint("bank", i, ".example"), "select")
		m.ObserveRoute(fmt.Sprint("shop", i, ".example"), "select")
		m.ObserveDial("other", fmt.Sprint("bank", i, ".example"), errRefused)
		m.ObserveLookupFailure("other", fmt.Sprint("shop", i, ".example"), errRefused)
	}
	time.Sleep(500 * time.Millisecond)
	require.Zero(t, asked.Load(), "a site of direct was opened through the proxy")
	require.EqualValues(t, 120, m.getUrlTest("other").Delay)
}

// With disable_comparison no site is opened through another outbound. An outbound that failed for
// sites known to work stays failed while only its ping answers: without others to compare with, its
// next test took the sites for down and brought it back, to fail again.
func TestH_FailureCheckWithoutComparison(t *testing.T) {
	m, _, proxy, other, tests := proofMonitor(t, false)
	other.Store(true)
	var asked atomic.Int32
	through := m.reg().outbounds["other"].outbound.(*fakeOutbound)
	dial := through.dial
	through.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		asked.Add(1)
		return dial(ctx, network, destination)
	}
	m.failureCheck.Store(failureCheckOf(option.MonitoringOptions{FailureCheck: &option.FailureCheckOptions{DisableComparison: true}}))

	failNewSites(m, defaultFailureCheckFailures)
	time.Sleep(200 * time.Millisecond)
	require.False(t, tests.Load(), "sites that never answered prove nothing alone")

	failSites(m, defaultFailureCheckFailures, errRefused)
	testedAgain(t, m, tests)
	require.Equal(t, TimeoutDelay, lastResult(m).Delay)

	retest := func() {
		tests.Store(false)
		require.True(t, m.enqueueTask(&testTask{outboundTag: "proxy", cycleID: m.cycleSeq.Add(1), priority: true}))
		testedAgain(t, m, tests)
	}
	for range 2 {
		retest()
		require.Equal(t, TimeoutDelay, lastResult(m).Delay, "its ping answers, its sites still do not")
	}
	proxy.Store(true)
	retest()
	require.Less(t, lastResult(m).Delay, TimeoutDelay, "it carries them now")
	require.Nil(t, m.reg().outbounds["proxy"].failedSites.Load())
	require.Zero(t, asked.Load(), "a site was opened through the other outbound")
}

// askedSites notes the sites that are opened through the outbound tag.
func askedSites(m *OutboundMonitoring, tag string) (sites func() []string) {
	var access sync.Mutex
	var asked []string
	through := m.reg().outbounds[tag].outbound.(*fakeOutbound)
	dial := through.dial
	through.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if destination.Port == 443 {
			access.Lock()
			asked = append(asked, destination.AddrString())
			access.Unlock()
		}
		return dial(ctx, network, destination)
	}
	return func() []string {
		access.Lock()
		defer access.Unlock()
		return slices.Clone(asked)
	}
}

// A site that the route rules send to one proxy is not opened through another: its name may be private
// to that one. Nor is one whose route is not known, nor one that some connections were sent to that
// proxy for. They hide no site that may be compared.
func TestH_FailureCheckKeepsToTheRouteOfASite(t *testing.T) {
	m, _, _, other, tests := proofMonitor(t, false)
	other.Store(true)
	asked := askedSites(m, "other")

	for i := range defaultFailureCheckFailures {
		failNewSite(m, fmt.Sprint("a", i, ".private"), "proxy")
	}
	m.ObserveRoute("a-by-app.private", "select")
	failNewSite(m, "a-by-app.private", "proxy")
	m.ObserveDial("proxy", "a-unknown.example", errRefused)
	time.Sleep(200 * time.Millisecond)
	require.False(t, tests.Load(), "nothing to compare with: not tested")

	failNewSite(m, "z.example", "select")
	testedAgain(t, m, tests)
	require.Equal(t, TimeoutDelay, lastResult(m).Delay)
	require.Contains(t, lastResult(m).Error, "z.example answers through other")
	require.Equal(t, []string{"z.example"}, asked())
}

// An outbound that failed for sites known to work, which the rules allow no other: with nothing to
// compare with, its ping alone does not bring it back.
func TestH_FailureCheckRoutedSitesStayFailed(t *testing.T) {
	m, _, proxy, other, tests := proofMonitor(t, false)
	other.Store(true)
	asked := askedSites(m, "other")
	for i := range defaultFailureCheckFailures {
		site := fmt.Sprint("site", i, ".private")
		m.ObserveDial("proxy", site, nil)
	}
	for i := range defaultFailureCheckFailures {
		failNewSite(m, fmt.Sprint("site", i, ".private"), "proxy")
	}
	testedAgain(t, m, tests)
	require.Equal(t, TimeoutDelay, lastResult(m).Delay)
	retest := func() {
		tests.Store(false)
		require.True(t, m.enqueueTask(&testTask{outboundTag: "proxy", cycleID: m.cycleSeq.Add(1), priority: true}))
		testedAgain(t, m, tests)
	}
	retest()
	require.Equal(t, TimeoutDelay, lastResult(m).Delay)
	m.ForgetRoutes() // a hot reload
	retest()
	require.Equal(t, TimeoutDelay, lastResult(m).Delay)
	proxy.Store(true)
	retest()
	require.Less(t, lastResult(m).Delay, TimeoutDelay)
	require.Empty(t, asked())
}

// A name asked through one outbound, of a site that the rules send to another, says nothing of the
// first: it may not be opened through it.
func TestH_FailureCheckLeavesLookupsOfOtherRoutes(t *testing.T) {
	m, _, _, other, tests := proofMonitor(t, false)
	other.Store(true)
	asked := askedSites(m, "proxy")
	for i := range 2 * defaultFailureCheckFailures {
		site := fmt.Sprint("name", i, ".private")
		m.ObserveRoute(site, "other")
		m.ObserveLookupFailure("proxy", site, context.DeadlineExceeded)
	}
	time.Sleep(200 * time.Millisecond)
	require.False(t, tests.Load())
	require.Empty(t, asked())
}
