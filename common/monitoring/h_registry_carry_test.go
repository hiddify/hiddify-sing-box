package monitoring

import (
	"errors"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// missingMonitor is a monitor whose "proxy" worked, failed for a site before, and has a test that
// just missed its first mark: that test, and the state it holds.
func missingMonitor(t *testing.T) (m *OutboundMonitoring, task *testTask, state *outboundState) {
	proxy := &fakeOutbound{tag: "proxy"}
	group := &fakeGroup{fakeOutbound: fakeOutbound{tag: "group"}, all: []string{"proxy"}}
	m = newTestMonitor(t, nil, option.MonitoringOptions{Interval: badoption.Duration(time.Hour)}, proxy, group)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	setHistory(m, "proxy", 120, false, nil)
	state = m.getState("proxy")
	state.failedSites.Store(&[]string{"site.example"})
	state.answeredConn.Store(true)
	task = &testTask{outboundTag: "proxy"}
	m.applyInterim(task, state, adapter.URLTestHistory{Time: time.Now(), Delay: TimeoutDelay}, true)
	return m, task, state
}

func groupDelay(m *OutboundMonitoring) uint16 { return m.OutboundsHistory("group")["proxy"].Delay }

// A hot reload while a test of a working outbound is late: the miss became a failure, on which a
// balancer closes the outbound's connections. It stays a miss until that test ends, however it ends.
func TestH_ReloadKeepsATentativeMiss(t *testing.T) {
	for _, c := range []struct {
		name  string
		end   func(m *OutboundMonitoring, task *testTask, state *outboundState)
		delay uint16
	}{
		{"answers", func(m *OutboundMonitoring, task *testTask, state *outboundState) {
			m.settle(task, state, adapter.URLTestHistory{Time: time.Now(), Delay: 90}, nil, true)
		}, 90},
		{"fails", func(m *OutboundMonitoring, task *testTask, state *outboundState) {
			m.settle(task, state, adapter.URLTestHistory{Time: time.Now(), Delay: TimeoutDelay}, errors.New("silent"), true)
		}, TimeoutDelay},
		{"dropped", func(m *OutboundMonitoring, task *testTask, state *outboundState) { m.dropCheck(task, state) }, 120},
	} {
		t.Run(c.name, func(t *testing.T) {
			m, task, state := missingMonitor(t)
			require.NoError(t, m.Reload())
			require.EqualValues(t, 120, groupDelay(m), "the group keeps the last result")
			require.True(t, isTentative(m))
			require.NotNil(t, m.getState("proxy").failedSites.Load(), "a ping alone still does not bring it back")
			require.True(t, m.getState("proxy").answeredConn.Load())
			c.end(m, task, state)
			require.Equal(t, c.delay, groupDelay(m))
			require.False(t, isTentative(m), "the miss ends with its test")
		})
	}
}

// The test ends while the reload builds the new registry, which has copied the miss already.
func TestH_ReloadTakesALateResult(t *testing.T) {
	m, task, state := missingMonitor(t)
	previous := m.reg()
	registry, err := m.buildRegistry(previous)
	require.NoError(t, err)
	m.dropCheck(task, state)
	m.registry.Store(registry)
	carryLate(previous, registry)
	require.False(t, isTentative(m))
	require.EqualValues(t, 120, groupDelay(m))
}

// A replaced outbound may have another server: it keeps the last real result as a cached one, not
// the old one's miss or failed sites, and the old one's test says nothing of it.
func TestH_ReloadForgetsTheOldInstance(t *testing.T) {
	m, task, state := missingMonitor(t)
	manager := m.outboundManager.(*fakeOutboundManager)
	manager.list = []adapter.Outbound{&fakeOutbound{tag: "proxy"}, manager.list[1]}
	require.NoError(t, m.Reload())
	check := func() {
		t.Helper()
		result := m.OutboundsHistory("group")["proxy"]
		require.EqualValues(t, 120, result.Delay)
		require.True(t, result.IsFromCache)
		require.False(t, isTentative(m))
		require.Nil(t, m.getState("proxy").failedSites.Load())
		require.False(t, m.getState("proxy").answeredConn.Load())
	}
	check()
	m.settle(task, state, adapter.URLTestHistory{Time: time.Now(), Delay: TimeoutDelay}, errors.New("closed"), true)
	check()
}
