package monitoring

import (
	"context"
	"fmt"
	"net"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func refillMonitor(t *testing.T, keepTop *option.KeepTopOptions, delays []int64) (*OutboundMonitoring, []*topLazy) {
	link, addr := slowServer(t)
	var lazies []*topLazy
	var outbounds []adapter.Outbound
	for i, delay := range delays {
		lazy := newTopLazy(fmt.Sprint("p", i), addr, delay)
		lazies = append(lazies, lazy)
		outbounds = append(outbounds, lazy)
	}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		URLs:           []string{link},
		Interval:       badoption.Duration(time.Hour),
		URLTestTimeout: badoption.Duration(2 * time.Second),
		KeepTop:        keepTop,
	}, outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	return m, lazies
}

func keptAre(m *OutboundMonitoring, tags ...string) func() bool {
	return func() bool { return slices.Equal(keptLazies(m), tags) }
}

func setRecheckWait(t *testing.T, wait time.Duration) {
	previous := keepTopRecheckWait
	keepTopRecheckWait = func(int) time.Duration { return wait }
	t.Cleanup(func() { keepTopRecheckWait = previous })
}

func init() { keepTopRetestAfter = 50 * time.Millisecond }

func TestH_KeepTopRecheckWait(t *testing.T) {
	for rechecks, wait := range []time.Duration{10 * time.Minute, 30 * time.Minute, time.Hour, 2 * time.Hour, 4 * time.Hour, 6 * time.Hour, 6 * time.Hour} {
		require.Equal(t, wait, keepTopRecheckWait(rechecks))
	}
	require.Equal(t, 6*time.Hour, keepTopRecheckWait(50))
}

// One failed test does not cost a kept outbound its place: it is tested once more, and stays
// when that test answers.
func TestH_KeepTopOneFailedTestKeepsThePlace(t *testing.T) {
	setRecheckWait(t, time.Hour)
	m, lazies := refillMonitor(t, &option.KeepTopOptions{Count: 2, Batch: 1}, []int64{10, 20, 30, -1})
	require.Eventually(t, keptAre(m, "p0", "p1"), 20*time.Second, 5*time.Millisecond)
	lazies[1].delay.Store(-1)
	require.NoError(t, m.TestNow("p1"))
	require.Eventually(t, func() bool { return lazies[1].tests.Load() >= 2 }, 20*time.Second, time.Millisecond, "the test that fails")
	lazies[1].delay.Store(20)
	require.Eventually(t, func() bool { return lazies[1].tests.Load() >= 3 }, 20*time.Second, 5*time.Millisecond, "tested once more")
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, []string{"p0", "p1"}, keptLazies(m))
	require.EqualValues(t, 1, lazies[2].tests.Load(), "no pick for one failed test")
}

// With a count, a kept outbound that stops answering is replaced by the next that answers,
// without testing all the ones at rest; with none to take its place, the ones at rest are tested
// again later, and the one that answers then is used.
func TestH_KeepTopRefillsAPlace(t *testing.T) {
	setRecheckWait(t, time.Hour)
	m, lazies := refillMonitor(t, &option.KeepTopOptions{Count: 2, Batch: 1}, []int64{10, 20, 30, -1, -1, -1})
	require.Eventually(t, keptAre(m, "p0", "p1"), 20*time.Second, 5*time.Millisecond)
	m.keepTop.access.Lock()
	require.True(t, m.keepTop.recheckAt.IsZero(), "all the places are taken: nothing to look for")
	m.keepTop.access.Unlock()

	lazies[1].delay.Store(-1)
	require.NoError(t, m.TestNow("p1"))
	require.Eventually(t, keptAre(m, "p0", "p2"), 20*time.Second, 5*time.Millisecond, "the next that answers takes the place")
	require.EqualValues(t, 1, lazies[5].tests.Load(), "the pick ended once the place was filled")
	require.EqualValues(t, 1, lazies[0].tests.Load(), "the one that answers is not tested again")

	// none at rest answers: one fewer is kept, and they are tested again after the wait
	setRecheckWait(t, 300*time.Millisecond)
	lazies[2].delay.Store(-1)
	require.NoError(t, m.TestNow("p2"))
	require.Eventually(t, keptAre(m, "p0"), 20*time.Second, 5*time.Millisecond)
	rechecks := func() int {
		m.keepTop.access.Lock()
		defer m.keepTop.access.Unlock()
		return m.keepTop.rechecks
	}
	require.Eventually(t, func() bool { return rechecks() >= 2 }, 30*time.Second, 5*time.Millisecond, "nothing came back: the wait grows")
	lazies[1].delay.Store(20)
	require.Eventually(t, keptAre(m, "p0", "p1"), 30*time.Second, 5*time.Millisecond, "it answers again: it is used again")
	require.Equal(t, 0, rechecks())
}

// With answering, an outbound that rests because it did not answer is used again when it answers
// a later test of the ones at rest, or a test asked for by its tag.
func TestH_KeepTopAnsweringComesBack(t *testing.T) {
	setRecheckWait(t, time.Hour)
	m, lazies := refillMonitor(t, &option.KeepTopOptions{Answering: true}, []int64{10, -1, 30})
	require.Eventually(t, keptAre(m, "p0", "p2"), 20*time.Second, 5*time.Millisecond)

	// the user tests the list: the one that answers now comes out of rest
	lazies[1].delay.Store(20)
	m.TestOutbounds([]string{"p1"}, "test")
	require.Eventually(t, keptAre(m, "p0", "p1", "p2"), 20*time.Second, 5*time.Millisecond)
	require.False(t, m.Parked("p1"))

	// it stops, rests, and answers again: found by the next test of the ones at rest
	setRecheckWait(t, 300*time.Millisecond)
	lazies[2].delay.Store(-1)
	require.NoError(t, m.TestNow("p2"))
	require.Eventually(t, keptAre(m, "p0", "p1"), 20*time.Second, 5*time.Millisecond)
	tests := lazies[0].tests.Load()
	lazies[2].delay.Store(30)
	require.Eventually(t, keptAre(m, "p0", "p1", "p2"), 30*time.Second, 5*time.Millisecond)
	require.Equal(t, tests, lazies[0].tests.Load(), "the ones in use are not tested for it")
}

// With every place taken, an outbound at rest that answers a test asked for by its tag faster than
// the slowest kept one takes its place; one that is slower stays at rest.
func TestH_KeepTopFasterAtRestTakesThePlace(t *testing.T) {
	setRecheckWait(t, time.Hour)
	m, lazies := refillMonitor(t, &option.KeepTopOptions{Count: 2, Batch: 1, Refresh: badoption.Duration(-1)}, []int64{100, 200, 300, 400})
	require.Eventually(t, keptAre(m, "p0", "p1"), 20*time.Second, 5*time.Millisecond)

	m.TestOutbounds([]string{"p3"}, "test")
	require.Eventually(t, func() bool { return lazies[3].tests.Load() >= 2 }, 20*time.Second, 5*time.Millisecond)
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, []string{"p0", "p1"}, keptLazies(m), "slower than the kept ones: it stays at rest")

	lazies[2].delay.Store(20)
	m.TestOutbounds([]string{"p2"}, "test")
	require.Eventually(t, keptAre(m, "p0", "p2"), 20*time.Second, 5*time.Millisecond, "faster: it takes the slowest one's place")
	require.True(t, m.Parked("p1"))
}

// With every place taken, a refresh goes through the ones at rest again: one that got faster since
// the pick, and one that answered before and failed, are tested and the faster takes a place. The
// kept ones that answer are not tested for it.
func TestH_KeepTopRefreshLooksAtTheOnesAtRest(t *testing.T) {
	setRecheckWait(t, time.Hour)
	m, lazies := refillMonitor(t, &option.KeepTopOptions{Count: 2, Batch: 1, Quick: true, Refresh: badoption.Duration(time.Hour)}, []int64{100, 200, 300, 400})
	require.Eventually(t, keptAre(m, "p0", "p1"), 20*time.Second, 5*time.Millisecond)
	before := lazies[0].tests.Load()

	// the results of the ones at rest are older than the refresh, and p2 is fast now
	m.keepTop.access.Lock()
	for _, tag := range []string{"p2", "p3"} {
		m.keepTop.pings[tag].Time = time.Now().Add(-2 * time.Hour).Unix()
	}
	m.keepTop.refreshAt = time.Now()
	m.keepTop.access.Unlock()
	lazies[2].delay.Store(20)
	m.keepTopEvaluate()
	require.Eventually(t, keptAre(m, "p0", "p2"), 20*time.Second, 5*time.Millisecond, "the refresh finds the faster one")
	require.Equal(t, before, lazies[0].tests.Load(), "the kept ones that answer are not tested for it")

	m.keepTop.access.Lock()
	next := m.keepTop.refreshAt
	m.keepTop.access.Unlock()
	require.WithinDuration(t, time.Now().Add(time.Hour), next, time.Minute, "the next refresh is set")
}

// A hot reload that brings outbounds never tested (a subscription's update) tests them at once:
// the kept ones that answer stay, and a new one that is faster takes a place.
func TestH_KeepTopReloadTestsTheNewOnes(t *testing.T) {
	setRecheckWait(t, time.Hour)
	m, lazies := refillMonitor(t, &option.KeepTopOptions{Count: 2, Batch: 1, Quick: true}, []int64{100, 200, 300})
	require.Eventually(t, keptAre(m, "p0", "p1"), 20*time.Second, 5*time.Millisecond)
	before := lazies[0].tests.Load()

	fresh := &topLazy{}
	fresh.tag = "p9"
	fresh.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		fresh.tests.Add(1)
		time.Sleep(20 * time.Millisecond)
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, destination.String())
	}
	manager := m.outboundManager.(*fakeOutboundManager)
	manager.list = append(manager.list, fresh)
	require.NoError(t, m.Reload())
	require.Eventually(t, keptAre(m, "p0", "p9"), 20*time.Second, 5*time.Millisecond, "the new one is tested, and it is faster")
	require.Equal(t, before, lazies[0].tests.Load(), "the kept ones that answer are not tested for it")
}


// With first_found the pick ends once count answer, without testing the others; a refresh still
// looks at the ones at rest, and a faster one takes a place.
func TestH_KeepTopFirstFound(t *testing.T) {
	setRecheckWait(t, time.Hour)
	m, lazies := refillMonitor(t, &option.KeepTopOptions{Count: 2, Batch: 1, FirstFound: true, Refresh: badoption.Duration(time.Hour)}, []int64{300, 200, 100, 50, 10})
	require.Eventually(t, keptAre(m, "p0", "p1"), 20*time.Second, 5*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	for _, lazy := range lazies[2:] {
		require.EqualValues(t, 0, lazy.tests.Load(), "two answered: the others are not tested")
	}
	m.keepTop.access.Lock()
	m.keepTop.refreshAt = time.Now()
	m.keepTop.access.Unlock()
	m.keepTopEvaluate()
	require.Eventually(t, keptAre(m, "p3", "p4"), 20*time.Second, 5*time.Millisecond, "the refresh finds the faster ones")
}
