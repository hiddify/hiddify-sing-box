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

// hOnTheWay is a hop with its own dials, and two servers behind it that always answer, in a group.
func hOnTheWay(t *testing.T, gap time.Duration, hopDial func() error) (*OutboundMonitoring, *atomic.Int32, *hDialCounter) {
	url, server := noContentServer(t)
	var hopTests atomic.Int32
	hop := &fakeOutbound{tag: "hop", dial: dialTo(server, func(context.Context) error {
		time.Sleep(3 * time.Millisecond) // 0 ms is "not measured"
		hopTests.Add(1)
		return hopDial()
	})}
	counter := &hDialCounter{dialed: make(map[string]bool)}
	answers := dialTo(server, func(context.Context) error {
		time.Sleep(3 * time.Millisecond)
		return nil
	})
	first := &fakeOutbound{tag: "p0", deps: []string{"hop"}, dial: counter.dialer("p0", server, answers)}
	second := &fakeOutbound{tag: "p1", deps: []string{"hop"}, dial: counter.dialer("p1", server, answers)}
	group := &fakeGroup{fakeOutbound: fakeOutbound{tag: "select", deps: []string{"p0", "p1"}}, all: []string{"p0", "p1"}}
	group.sel(first)
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		URLs:           []string{url},
		URLTestTimeout: badoption.Duration(time.Second),
		RetestGap:      badoption.Duration(gap),
	}, []adapter.Outbound{hop, first, second, group}...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	return m, &hopTests, counter
}

// The Unblocker's WARP lost its ping, and the servers behind it answer (hiddify-app#3152): it is tested
// again, by a server's test that answered as by a connection that was, not an hour later.
func TestH_AnswerThroughAFailedHopHasItTested(t *testing.T) {
	for name, answered := range map[string]func(m *OutboundMonitoring){
		"test":       func(m *OutboundMonitoring) { m.executeTask(&testTask{outboundTag: "p0", cycleID: 1}) },
		"connection": func(m *OutboundMonitoring) { m.ObserveDial("p0", "example.org", nil) },
	} {
		t.Run(name, func(t *testing.T) {
			m, _, counter := hOnTheWay(t, 50*time.Millisecond, func() error { return nil })
			setHistory(m, "p0", 138, false, nil)
			setHistory(m, "p1", 150, false, nil)
			hSetFailed(m, "hop", time.Now())
			m.getState("hop").testEnded()
			answered(m)
			require.Eventually(t, func() bool { return m.getUrlTest("hop").Delay < TimeoutDelay }, 5*time.Second, 5*time.Millisecond)
			time.Sleep(100 * time.Millisecond)
			require.NotContains(t, hDialed(counter), "p1", "it answered through the hop: its result stands")
		})
	}
}

// Nothing answers through a hop that does not work, so it stays failed and is left alone; and one whose
// test fails while connections are answered through it is not pinged with each of them.
func TestH_FailedHopIsNotTestedOverAndOver(t *testing.T) {
	const gap = 40 * time.Millisecond
	m, hopTests, _ := hOnTheWay(t, gap, func() error { return errRefused })
	setHistory(m, "p0", 138, false, nil)
	hSetFailed(m, "hop", time.Now())
	m.ObserveDial("p0", "example.org", errRefused)
	time.Sleep(2 * gap)
	require.Zero(t, hopTests.Load())
	for end := time.Now().Add(20 * gap); time.Now().Before(end); time.Sleep(time.Millisecond) {
		m.ObserveDial("p0", "example.org", nil)
	}
	require.GreaterOrEqual(t, hopTests.Load(), int32(2))
	require.LessOrEqual(t, hopTests.Load(), int32(5), "at 0, 2, 6 and 14 gaps")
	require.Equal(t, TimeoutDelay, m.getUrlTest("hop").Delay)
}

// One lost ping of a hop that worked is not shown as a failure; two are.
func TestH_MissedTestOfAHopIsAskedAgain(t *testing.T) {
	for misses, fails := range map[int32]bool{1: false, 9: true} {
		var dials atomic.Int32
		m, hopTests, _ := hOnTheWay(t, time.Hour, func() error {
			if dials.Add(1) <= misses {
				return errRefused
			}
			return nil
		})
		setHistory(m, "hop", 80, false, nil)
		m.executeTask(&testTask{outboundTag: "hop", cycleID: 1})
		require.EqualValues(t, 2, hopTests.Load())
		require.Equal(t, fails, m.getUrlTest("hop").Delay >= TimeoutDelay)
	}
}

// The hop of a selector (the Unblocker's selectable mode) is in a group, and in use all the same.
func TestH_NothingInTheHopsPlace(t *testing.T) {
	hop, other := &fakeOutbound{tag: "warp"}, &fakeOutbound{tag: "psiphon"}
	hops := &fakeGroup{fakeOutbound: fakeOutbound{tag: "hops", deps: []string{"warp", "psiphon"}}, all: []string{"warp", "psiphon"}}
	hops.sel(hop)
	server := &fakeOutbound{tag: "p0", deps: []string{"hops"}}
	group := &fakeGroup{fakeOutbound: fakeOutbound{tag: "select", deps: []string{"p0"}}, all: []string{"p0"}}
	group.sel(server)
	m := newTestMonitor(t, nil, option.MonitoringOptions{}, hop, other, hops, server, group)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	for tag, alone := range map[string]bool{"warp": true, "psiphon": false, "p0": false} {
		require.Equal(t, alone, m.nothingInItsPlace(tag, m.getState(tag)), tag)
	}
}
