package monitoring

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// A cycle tests the fastest members first, so the groups get the result of last run's best
// member first. Untested members have delay 0 and were sorted first, ahead of every cached one.
func TestH_MonitoringCycleTestsCachedFastestFirst(t *testing.T) {
	a, b, c, d := &fakeOutbound{tag: "a"}, &fakeOutbound{tag: "b"}, &fakeOutbound{tag: "c"}, &fakeOutbound{tag: "d"}
	m := newTestMonitor(t, nil, option.MonitoringOptions{}, a, b, c, d)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	setHistory(m, "b", 300, true, nil)
	setHistory(m, "c", 40, true, nil)
	setHistory(m, "d", 90, false, nil)
	for _, tag := range []string{"a", "b", "c", "d"} {
		m.reg().outbounds[tag].invalid = true
	}
	require.Equal(t, []string{"c", "a", "d", "b"}, m.collectCycleTargets(), "untested a after the fastest")
}

// A large subscription whose new members were all tested last waited a whole cycle of timeouts
// for them: they take every other place among the members that answered, by their delay, and
// the ones that failed come last.
func TestH_CycleOrderInterleavesUntested(t *testing.T) {
	t.Parallel()
	results := map[string]*topPing{"A": {Delay: 10}, "B": {Delay: 12}, "C": {Delay: 15}, "D": {Delay: timeoutPing}, "E": {}, "F": {}, "G": {}, "H": {}}
	require.Equal(t,
		[]string{"A", "E", "B", "F", "C", "G", "H", "D"},
		testOrder([]string{"D", "C", "E", "B", "F", "A", "G", "H"}, results))
	require.Equal(t,
		[]string{"A", "E", "B", "C", "D"},
		testOrder([]string{"D", "C", "E", "B", "A"}, results), "more answered than untested")
	require.Equal(t, []string{"x", "y"}, testOrder([]string{"x", "y"}, nil), "all untested keep their order")
}

// The last run's timeouts loaded as untested, Delay 0, and with the untested members between the
// fastest they were tested before the new members. A cached timeout stays one and is tested last,
// however old; a cached ping orders the tests however old it is.
func TestH_CycleOrderOfLoadedHistory(t *testing.T) {
	now := time.Now()
	saved, err := json.Marshal(History{OutboundData: map[string]*adapter.URLTestHistory{
		"fast":     {Time: now.Add(-time.Hour), Delay: 40},
		"slow":     {Time: now.Add(-time.Hour), Delay: 300},
		"failed":   {Time: now.Add(-time.Hour), Delay: TimeoutDelay},
		"lastweek": {Time: now.Add(-7 * 24 * time.Hour), Delay: 10},
		"oldfail":  {Time: now.Add(-7 * 24 * time.Hour), Delay: TimeoutDelay},
	}})
	require.NoError(t, err)
	cache := &fakeCache{data: map[string]*adapter.SavedBinary{"outbound_monitoring_history": {Content: saved}}}
	var outbounds []adapter.Outbound
	for _, tag := range []string{"fast", "slow", "failed", "lastweek", "oldfail", "new"} {
		outbounds = append(outbounds, &fakeOutbound{tag: tag})
	}
	m := newTestMonitor(t, cache, option.MonitoringOptions{}, outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	for _, tag := range []string{"fast", "slow", "failed", "lastweek", "oldfail", "new"} {
		m.reg().outbounds[tag].invalid = true
	}

	require.Equal(t, TimeoutDelay, m.getUrlTest("failed").Delay, "a cached timeout stays one")
	require.Equal(t, uint16(10), m.getUrlTest("lastweek").Delay, "an old ping is kept")

	require.Equal(t, []string{"lastweek", "new", "fast", "slow"}, m.collectCycleTargets()[:4], "the cached pings, fastest first, the untested between them")
	require.ElementsMatch(t, []string{"failed", "oldfail"}, m.collectCycleTargets()[4:], "the failures last")
}

// The first round of a large subscription tested its members in the order a map happened to give,
// so the time to the first working proxy was a matter of luck (3.5 to 46 seconds measured). The
// untested are tested in the order of the config, the first members of the subscription first.
func TestH_CycleTestsTheUntestedInConfigOrder(t *testing.T) {
	var outbounds []adapter.Outbound
	var tags []string
	for i := range 40 {
		tag := fmt.Sprint("proxy-", i)
		tags = append(tags, tag)
		outbounds = append(outbounds, &fakeOutbound{tag: tag})
	}
	m := newTestMonitor(t, nil, option.MonitoringOptions{}, outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	for _, tag := range tags {
		m.reg().outbounds[tag].invalid = true
	}
	require.Equal(t, tags, m.collectCycleTargets())
}

// A result has the time its test ended, a little after its cycle started, so at the next cycle it
// was a little younger than the interval and the outbound was left out: every outbound that
// answered was tested in every other cycle (hiddify-app #3151).
func TestH_CycleTestsWhatThePreviousCycleTested(t *testing.T) {
	previous, asked := &fakeOutbound{tag: "previous"}, &fakeOutbound{tag: "asked"}
	m := newTestMonitor(t, nil, option.MonitoringOptions{Interval: badoption.Duration(time.Minute)}, previous, asked)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	for tag, age := range map[string]time.Duration{"previous": 59500 * time.Millisecond, "asked": 10 * time.Second} {
		state := m.reg().outbounds[tag]
		state.invalid = false
		state.history.Delay = 50
		state.history.Time = time.Now().Add(-age)
	}
	require.Equal(t, []string{"previous"}, m.collectCycleTargets(), "one tested on request just now is left out")
}

// The schedule itself: an outbound that answers is tested in every cycle, not in every other one.
func TestH_ScheduleTestsAWorkingOutboundEveryInterval(t *testing.T) {
	url, addr := noContentServer(t)
	var tests atomic.Int32
	dial := dialTo(addr, nil)
	a := &fakeOutbound{tag: "a", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if destination.Addr.IsLoopback() { // the test URL, not the lookup of its exit IP
			tests.Add(1)
		}
		return dial(ctx, network, destination)
	}}
	const interval = 500 * time.Millisecond
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(interval),
		Workers:        1,
		URLs:           []string{url},
		URLTestTimeout: badoption.Duration(time.Second),
	}, a)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	time.Sleep(interval / 2) // the tests of the start are over
	before := tests.Load()
	time.Sleep(8 * interval)
	require.GreaterOrEqual(t, tests.Load()-before, int32(7), "8 cycles")
}
