package monitoring

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func hDialed(c *hDialCounter) map[string]bool {
	c.access.Lock()
	defer c.access.Unlock()
	dialed := make(map[string]bool)
	for tag := range c.dialed {
		dialed[tag] = true
	}
	return dialed
}

func hSetFailed(m *OutboundMonitoring, tag string, at time.Time) {
	setHistory(m, tag, TimeoutDelay, false, nil)
	state := m.getState(tag)
	state.mu.Lock()
	state.history.Time = at
	state.mu.Unlock()
}

// The hop was lost and is back (hiddify-app#3089): what failed meanwhile is tested again now, not at
// the next regular test; what answered, or had failed while the hop worked, is not.
func TestH_MonitoringReconnectedTestsWhatFailedMeanwhile(t *testing.T) {
	var works atomic.Bool
	works.Store(true)
	m, counter, _ := hBehindHop(t, 6, 2, &works)
	lost := time.Now().Add(-time.Minute)
	setHistory(m, "hop", 20, false, nil)
	hSetFailed(m, "p0", lost.Add(-time.Minute)) // dead anyway
	hSetFailed(m, "p1", lost.Add(30*time.Second))
	setHistory(m, "p2", 30, false, nil)
	setHistory(m, "p3", TimeoutDelay, true, nil) // of the previous run
	hSetFailed(m, "p5", lost.Add(40*time.Second))
	hStartWorkers(m, 2)
	m.Reconnected("hop", lost)
	require.Eventually(t, func() bool { return m.getUrlTest("p1").Delay < TimeoutDelay && m.getUrlTest("p5").Delay < TimeoutDelay }, 5*time.Second, 10*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, map[string]bool{"p1": true, "p5": true}, hDialed(counter))
}

// The hop's own test failed too: it is tested, and then what was measured through it.
func TestH_MonitoringReconnectedTestsTheFailedHopFirst(t *testing.T) {
	var works atomic.Bool
	works.Store(true)
	m, _, _ := hBehindHop(t, 4, 2, &works)
	lost := time.Now().Add(-time.Minute)
	for _, tag := range []string{"hop", "p0", "p3"} {
		hSetFailed(m, tag, lost.Add(time.Second))
	}
	hStartWorkers(m, 2)
	m.Reconnected("hop", lost)
	for _, tag := range []string{"hop", "p0", "p3"} {
		require.Eventually(t, func() bool { return m.getUrlTest(tag).Delay < TimeoutDelay }, 5*time.Second, 10*time.Millisecond, tag)
	}
}

// A test that still runs when the hop is back, and fails for the loss, is made again.
func TestH_MonitoringReconnectedWaitsForARunningTest(t *testing.T) {
	var works atomic.Bool
	works.Store(true)
	m, _, _ := hBehindHop(t, 3, 2, &works)
	setHistory(m, "hop", 20, false, nil)
	state := m.getState("p1")
	done := make(chan struct{})
	state.mu.Lock()
	state.testing, state.testDone = true, done
	state.mu.Unlock()
	hStartWorkers(m, 2)
	m.Reconnected("hop", time.Now())
	time.Sleep(50 * time.Millisecond)
	hSetFailed(m, "p1", time.Now())
	state.mu.Lock()
	state.testing = false
	close(done)
	state.mu.Unlock()
	require.Eventually(t, func() bool { return m.getUrlTest("p1").Delay < TimeoutDelay }, 5*time.Second, 10*time.Millisecond)
}
