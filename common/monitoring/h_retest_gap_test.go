package monitoring

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

const testRetestGap = 400 * time.Millisecond

// gapMonitor is a monitor of "proxy", which works, with a short retest_gap; dials counts its pings.
func gapMonitor(t *testing.T) (*OutboundMonitoring, *atomic.Int32) {
	url, addr := noContentServer(t)
	dials := &atomic.Int32{}
	proxy := &fakeOutbound{tag: "proxy", dial: dialTo(addr, func(context.Context) error {
		dials.Add(1)
		time.Sleep(5 * time.Millisecond) // a delay above 0 ms: 0 is untested
		return nil
	})}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:  badoption.Duration(time.Hour),
		URLs:      []string{url},
		RetestGap: badoption.Duration(testRetestGap),
	}, proxy)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	setHistory(m, "proxy", 120, false, nil)
	return m, dials
}

// Connections that fail one after the other through an outbound had it pinged each time. Now the
// pings they ask for are retest_gap apart; one the user asks for is not held back.
func TestH_FailedConnectionsPingApart(t *testing.T) {
	require.Equal(t, 30*time.Second, newTestMonitor(t, nil, option.MonitoringOptions{}).retestGap)

	m, dials := gapMonitor(t)
	fail := func(during time.Duration) {
		for end := time.Now().Add(during); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			require.NoError(t, m.InvalidateTest("proxy"))
		}
	}
	fail(testRetestGap / 2)
	require.Equal(t, int32(1), dials.Load(), "the first at once, the others wait")
	fail(testRetestGap)
	require.Equal(t, int32(2), dials.Load(), "one for all that failed meanwhile")
	require.Less(t, lastResult(m).Delay, TimeoutDelay)

	require.NoError(t, m.TestNow("proxy"))
	require.Eventually(t, func() bool { return dials.Load() == 3 }, testRetestGap/2, time.Millisecond, "asked for by the user: at once")
}

// A ping that waits is not made when a connection is answered meanwhile, nor after another test or
// another network.
func TestH_WaitingPingIsDropped(t *testing.T) {
	for name, event := range map[string]func(m *OutboundMonitoring){
		"answered": func(m *OutboundMonitoring) { m.ObserveDial("proxy", "site.example", nil) },
		"tested":   func(m *OutboundMonitoring) { m.reg().outbounds["proxy"].testEnded() },
		"closed":   func(m *OutboundMonitoring) { m.Close() },
	} {
		t.Run(name, func(t *testing.T) {
			m, dials := gapMonitor(t)
			state := m.reg().outbounds["proxy"]
			state.testEnded()
			require.NoError(t, m.InvalidateTest("proxy"))
			time.Sleep(testRetestGap / 4)
			event(m)
			time.Sleep(testRetestGap)
			require.Zero(t, dials.Load())
			state.mu.Lock()
			defer state.mu.Unlock()
			require.Nil(t, state.waiting)
		})
	}
}

// A test with the sites that failed takes the turn of a ping, waits its own gap after a test made
// meanwhile, and is told when it is not needed.
func TestH_SitesTakeTheTurnOfAPing(t *testing.T) {
	m, dials := gapMonitor(t)
	state := m.reg().outbounds["proxy"]
	state.testEnded()
	require.NoError(t, m.InvalidateTest("proxy"))
	turn := make(chan bool, 1)
	start := time.Now()
	require.True(t, m.afterGap(state, true, func(due bool) { turn <- due }))
	require.False(t, m.afterGap(state, true, func(bool) { t.Error("a second one") }))
	time.Sleep(testRetestGap / 2)
	state.testEnded()
	require.True(t, <-turn)
	require.GreaterOrEqual(t, time.Since(start), testRetestGap*3/2)
	require.Zero(t, dials.Load(), "not pinged too")

	require.True(t, m.afterGap(state, true, func(due bool) { turn <- due }))
	m.ObserveDial("proxy", "site.example", nil)
	require.False(t, <-turn, "a connection was answered")
}
