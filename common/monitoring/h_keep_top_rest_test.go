package monitoring

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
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

func testsOf(lazies []*topLazy) (tests int32) {
	for _, lazy := range lazies {
		tests += lazy.tests.Load()
	}
	return tests
}

// While the device sleeps, has no network, or opened no connection for the idle timeout, keep top
// starts no pick, though its refresh is due all the time; what ends that has it look again at once.
func TestH_KeepTopRests(t *testing.T) {
	for _, c := range []struct {
		name      string
		rest, end func(m *OutboundMonitoring)
	}{
		{"device", func(m *OutboundMonitoring) { m.pause.DevicePause() }, func(m *OutboundMonitoring) { m.pause.DeviceWake() }},
		{"network", func(m *OutboundMonitoring) { m.pause.NetworkPause() }, func(m *OutboundMonitoring) { m.pause.NetworkWake() }},
		{"idle", func(m *OutboundMonitoring) { m.lastActive.Store(time.Now().Add(-time.Hour)) }, func(m *OutboundMonitoring) { m.Touch() }},
		{"idle, a test asked for", func(m *OutboundMonitoring) { m.lastActive.Store(time.Now().Add(-time.Hour)) }, func(m *OutboundMonitoring) { _ = m.TestNow("unknown") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			setRecheckWait(t, time.Hour)
			m, lazies := refillMonitor(t, &option.KeepTopOptions{Count: 1, Batch: 1, Refresh: badoption.Duration(200 * time.Millisecond)}, []int64{10, 60, 70})
			require.Eventually(t, func() bool { return lazies[2].tests.Load() >= 2 }, 20*time.Second, 5*time.Millisecond, "it refreshes")
			c.rest(m)
			require.Eventually(t, func() bool { return !m.KeepTopPicking() }, 5*time.Second, 5*time.Millisecond, "the pick under way ends")
			time.Sleep(200 * time.Millisecond) // the last test's own end
			before := testsOf(lazies)
			time.Sleep(time.Second)
			require.Equal(t, before, testsOf(lazies), "nothing is tested")
			c.end(m)
			require.Eventually(t, func() bool { return testsOf(lazies) > before+2 }, 5*time.Second, 5*time.Millisecond, "it looks again, and goes on")
		})
	}
}

// The first pick is not held, even without a network: it goes through all of them once and says that
// none answers, so the app does not wait. It does not go round again until the network is back, and
// then at once, not after the wait between two rounds.
func TestH_KeepTopFirstPickWithoutNetwork(t *testing.T) {
	link, addr := slowServer(t)
	var lazies []*topLazy
	var outbounds []adapter.Outbound
	for i := range 4 {
		lazies = append(lazies, newTopLazy(fmt.Sprint("p", i), addr, -1))
		outbounds = append(outbounds, lazies[i])
	}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		URLs: []string{link}, Interval: badoption.Duration(time.Hour), URLTestTimeout: badoption.Duration(2 * time.Second),
		KeepTop: &option.KeepTopOptions{Count: 1, Batch: 1},
	}, outbounds...)
	m.pause.NetworkPause()
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	require.True(t, m.KeepTopSearching())
	require.Eventually(t, func() bool { return !m.KeepTopSearching() }, 20*time.Second, 5*time.Millisecond, "the app is told that none answers")
	for _, lazy := range lazies {
		require.Positive(t, lazy.tests.Load(), lazy.tag)
	}

	time.Sleep(300 * time.Millisecond)
	before := testsOf(lazies)
	m.keepTop.access.Lock()
	m.keepTop.hold = time.Now() // the wait between two rounds is over
	m.keepTopArmLocked(&m.keepTop)
	m.keepTop.access.Unlock()
	time.Sleep(500 * time.Millisecond)
	require.Equal(t, before, testsOf(lazies), "no other round without a network")
	m.keepTop.access.Lock()
	m.keepTop.hold = time.Now().Add(time.Hour)
	m.keepTop.access.Unlock()

	lazies[3].delay.Store(20)
	m.pause.NetworkWake()
	require.Eventually(t, keptAre(m, "p3"), 10*time.Second, 5*time.Millisecond, "the network is back: it does not wait")
	require.False(t, m.KeepTopSearching())
}

// With countries, a pick keeps an outbound once its place is looked up, and a sleep cancels the
// lookups (ipLookupsFollowPause). Every outbound answered then and none could be kept: the wake goes
// on with the pick, and does not leave it to the next cycle.
func TestH_KeepTopGoesOnAfterSleepCancelledThePlaces(t *testing.T) {
	var silent atomic.Bool
	silent.Store(true)
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Millisecond)
		if r.URL.Path != "/ip" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if silent.Load() {
			<-r.Context().Done()
			return
		}
		fmt.Fprint(w, `{"ip":"198.51.100.7","country_code":"NL"}`)
	}))
	t.Cleanup(web.Close)
	var outbounds []adapter.Outbound
	for i := range 3 {
		lazy := newTopLazy(fmt.Sprint("p", i), M.Socksaddr{}, int64(1+40*i))
		lazy.dial = func(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
			time.Sleep(time.Duration(lazy.delay.Load()) * time.Millisecond)
			return new(net.Dialer).DialContext(ctx, network, web.Listener.Addr().String())
		}
		outbounds = append(outbounds, lazy)
	}
	options := placeOptions(option.KeepTopOptions{Count: 1, Countries: []string{"NL"}})
	options.URLTestTimeout = badoption.Duration(20 * time.Second) // no lookup ends by itself
	m := newTestMonitor(t, nil, options, outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	require.Eventually(t, func() bool { return !m.KeepTopSearching() }, 10*time.Second, 5*time.Millisecond, "all answered, none has a place")
	time.Sleep(500 * time.Millisecond) // the tests the next round began with

	m.pause.DevicePause()
	require.Nil(t, keptLazies(m))
	silent.Store(false)
	m.keepTop.access.Lock()
	m.keepTop.hold = time.Now() // the wait between two rounds passed in the sleep
	m.keepTop.access.Unlock()
	m.pause.DeviceWake()
	require.Eventually(t, func() bool { return len(keptLazies(m)) == 1 }, 10*time.Second, 5*time.Millisecond, "the pick stopped with the sleep")
}
