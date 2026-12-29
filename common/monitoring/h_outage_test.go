package monitoring

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// outageMonitor is a started monitor with an hour between its cycles, of proxies that answer while online
// and are not in dead; tests counts their tests.
func outageMonitor(t *testing.T, online *atomic.Bool, dead map[string]bool, tests *atomic.Int64, tags ...string) *OutboundMonitoring {
	waits := outageWaits
	outageWaits = []time.Duration{100 * time.Millisecond, 200 * time.Millisecond}
	t.Cleanup(func() { outageWaits = waits }) // after the monitor closed: cleanups run last first
	url, addr := noContentServer(t)
	var outbounds []adapter.Outbound
	for _, tag := range tags {
		outbounds = append(outbounds, &fakeOutbound{tag: tag, dial: dialTo(addr, func(context.Context) error {
			tests.Add(1)
			if !online.Load() || dead[tag] {
				return errors.New("no answer")
			}
			time.Sleep(5 * time.Millisecond)
			return nil
		})})
	}
	m := newTestMonitor(t, nil, option.MonitoringOptions{Interval: badoption.Duration(time.Hour), URLs: []string{url}}, outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	return m
}

func works(m *OutboundMonitoring, tag string) bool {
	state := m.getState(tag)
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.workedLocked()
}

// hiddify-app#3145: the internet is gone and comes back without the interface changing. One proxy does not
// come back; the others are found working at once, not an interval later.
func TestH_OutageEndsWhenAProxyAnswersAgain(t *testing.T) {
	online, tests := &atomic.Bool{}, &atomic.Int64{}
	online.Store(true)
	dead := map[string]bool{"d": true}
	m := outageMonitor(t, online, dead, tests, "a", "b", "c", "d")
	require.Eventually(t, func() bool { return works(m, "a") && works(m, "b") && works(m, "c") && !m.cycleRunning.Load() }, 5*time.Second, 5*time.Millisecond)
	require.False(t, m.outage.on.Load(), "a dead proxy among working ones is no outage")

	online.Store(false)
	for _, tag := range []string{"a", "b", "c", "d"} {
		require.NoError(t, m.testNow(tag, true, "test"))
	}
	require.Eventually(t, m.outage.on.Load, 15*time.Second, 5*time.Millisecond)
	before := tests.Load()
	require.Eventually(t, func() bool { return tests.Load() > before }, 5*time.Second, 5*time.Millisecond, "tested again during the outage")

	online.Store(true)
	require.Eventually(t, func() bool { return works(m, "a") && works(m, "b") && works(m, "c") }, 5*time.Second, 5*time.Millisecond)
	require.False(t, m.outage.on.Load())
	require.Eventually(t, func() bool { return !m.cycleRunning.Load() }, 5*time.Second, 5*time.Millisecond)
	settled := tests.Load()
	time.Sleep(500 * time.Millisecond)
	require.Equal(t, settled, tests.Load(), "and nothing is tested after it")
}

// A connection answered through a proxy ends the wait, however long it is.
func TestH_OutageEndsWithAnAnsweredConnection(t *testing.T) {
	online, tests := &atomic.Bool{}, &atomic.Int64{}
	m := outageMonitor(t, online, nil, tests, "a", "b")
	require.Eventually(t, m.outage.on.Load, 15*time.Second, 5*time.Millisecond)
	m.outage.access.Lock()
	m.outage.timer.Stop() // no probe any more
	m.outage.access.Unlock()
	require.Eventually(t, func() bool { return !m.cycleRunning.Load() }, 15*time.Second, 5*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	online.Store(true)
	m.ObserveDial("a", "site.example", nil)
	require.Eventually(t, func() bool { return works(m, "a") && works(m, "b") }, 5*time.Second, 5*time.Millisecond)
}

// Nothing is tested without a network, nor when nothing uses the proxies.
func TestH_OutageRests(t *testing.T) {
	for name, rest := range map[string]func(m *OutboundMonitoring){
		"no network": func(m *OutboundMonitoring) { m.pause.NetworkPause() },
		"unused":     func(m *OutboundMonitoring) { m.lastActive.Store(time.Now().Add(-24 * time.Hour)) },
	} {
		t.Run(name, func(t *testing.T) {
			tests := &atomic.Int64{}
			m := outageMonitor(t, &atomic.Bool{}, nil, tests, "a", "b")
			require.Eventually(t, m.outage.on.Load, 15*time.Second, 5*time.Millisecond)
			rest(m)
			require.Eventually(t, func() bool { return !m.outage.on.Load() && !m.cycleRunning.Load() }, 15*time.Second, 5*time.Millisecond)
			time.Sleep(200 * time.Millisecond)
			settled := tests.Load()
			time.Sleep(500 * time.Millisecond)
			require.Equal(t, settled, tests.Load())
		})
	}
}
