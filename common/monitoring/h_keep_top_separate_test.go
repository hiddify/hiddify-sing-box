package monitoring

import (
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// A separate keep top and the main one each choose among their own outbounds, by their own options,
// also after a hot reload of the options.
func TestH_KeepTopSeparate(t *testing.T) {
	link, addr := slowServer(t)
	delays := []int64{10, 60, 500, 550, 150, 600} // p0 to p2 of the main one, p3 to p5 separate
	var lazies []*topLazy
	var outbounds []adapter.Outbound
	for i, delay := range delays {
		lazy := newTopLazy(fmt.Sprint("p", i), addr, delay)
		lazies = append(lazies, lazy)
		outbounds = append(outbounds, lazy)
	}
	limit := func(ms int) badoption.Duration { return badoption.Duration(time.Duration(ms) * time.Millisecond) }
	hop := badoption.Listable[string]{"p3", "p4", "p5"}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		URLs:           []string{link},
		Interval:       badoption.Duration(time.Hour),
		DebounceWindow: limit(10),
		URLTestTimeout: limit(2000),
		// slower than the main one's limit, all of the separate ones: it is not for them
		KeepTop: &option.KeepTopOptions{MaxDelay: limit(100), Batch: 10, Separate: []option.KeepTopSeparateOptions{{Outbounds: hop, Count: 1}}},
	}, outbounds...)
	used := func(tags ...string) {
		t.Helper()
		require.Eventually(t, func() bool {
			return !m.KeepTopPicking() && slices.Equal(usedLazies(m, lazies), tags)
		}, 20*time.Second, 5*time.Millisecond, "want %v", tags)
	}
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	used("p0", "p1", "p4")

	// other options of the separate one leave the main one's choice as it is, and the other way round
	m.SetKeepTop(&option.KeepTopOptions{MaxDelay: limit(100), Batch: 10, Separate: []option.KeepTopSeparateOptions{{Outbounds: hop, MaxDelay: limit(575)}}})
	used("p0", "p1", "p3", "p4")
	m.SetKeepTop(&option.KeepTopOptions{Count: 1, Batch: 10, Separate: []option.KeepTopSeparateOptions{{Outbounds: hop, MaxDelay: limit(575)}}})
	used("p0", "p3", "p4")

	// nothing to leave out in one of them: it uses all of its own
	m.SetKeepTop(&option.KeepTopOptions{Count: 1, Batch: 10, Separate: []option.KeepTopSeparateOptions{{Outbounds: hop}}})
	used("p0", "p3", "p4", "p5")
	m.SetKeepTop(&option.KeepTopOptions{Batch: 10, Separate: []option.KeepTopSeparateOptions{{Outbounds: hop, Count: 1}}})
	used("p0", "p1", "p2", "p4")

	// separate no more: the main one chooses among all
	m.SetKeepTop(&option.KeepTopOptions{Count: 1, Batch: 10})
	used("p0")
	m.SetKeepTop(&option.KeepTopOptions{Count: 1, Batch: 10, Separate: []option.KeepTopSeparateOptions{{Outbounds: hop, Count: 2}}})
	used("p0", "p3", "p4")
	m.SetKeepTop(nil)
	used("p0", "p1", "p2", "p3", "p4", "p5")
}

// An outbound of a separate keep top that joins the main one is looked at, though the kept ones answer.
func TestH_KeepTopSeparateJoinsTheMain(t *testing.T) {
	link, addr := slowServer(t)
	var lazies []*topLazy
	var outbounds []adapter.Outbound
	for i, delay := range []int64{200, 400, 10} {
		lazy := newTopLazy(fmt.Sprint("p", i), addr, delay)
		lazies = append(lazies, lazy)
		outbounds = append(outbounds, lazy)
	}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		URLs:           []string{link},
		Interval:       badoption.Duration(time.Hour),
		DebounceWindow: badoption.Duration(10 * time.Millisecond),
		URLTestTimeout: badoption.Duration(2 * time.Second),
		KeepTop:        &option.KeepTopOptions{Count: 1, Batch: 10, Separate: []option.KeepTopSeparateOptions{{Outbounds: []string{"p2"}, Count: 1}}},
	}, outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	require.Eventually(t, func() bool { return slices.Equal(usedLazies(m, lazies), []string{"p0", "p2"}) }, 20*time.Second, 5*time.Millisecond)
	m.SetKeepTop(&option.KeepTopOptions{Count: 1, Batch: 10})
	require.Eventually(t, func() bool { return !m.KeepTopPicking() && slices.Equal(usedLazies(m, lazies), []string{"p2"}) }, 20*time.Second, 5*time.Millisecond)
}
