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

// keep_top.max_delay: with count 0 keep top keeps every outbound fast enough and rests the slower
// ones, which answer, and the dead; one kept that turns slow is replaced; a new limit applies to
// the pings already known; a selected one is used whatever its ping.
func TestH_KeepTopMaxDelay(t *testing.T) {
	link, addr := slowServer(t)
	delays := []int64{20, 400, -1, 30, 500}
	var lazies []*topLazy
	var outbounds []adapter.Outbound
	var all []string
	for i, delay := range delays {
		lazy := newTopLazy(fmt.Sprint("p", i), addr, delay)
		lazies = append(lazies, lazy)
		outbounds = append(outbounds, lazy)
		all = append(all, lazy.tag)
	}
	plain := &fakeOutbound{tag: "plain", dial: dialTo(addr, nil)}
	selector := &pickSelector{fakeGroup{fakeOutbound: fakeOutbound{tag: "select"}, all: append([]string{"plain"}, all...), selected: plain}}
	outbounds = append(outbounds, plain, selector)
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		URLs:           []string{link},
		Interval:       badoption.Duration(time.Hour),
		DebounceWindow: badoption.Duration(10 * time.Millisecond),
		URLTestTimeout: badoption.Duration(2 * time.Second),
		KeepTop:        &option.KeepTopOptions{MaxDelay: badoption.Duration(200 * time.Millisecond), Batch: 5},
	}, outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))

	require.Eventually(t, func() bool { return slices.Equal(keptLazies(m), []string{"p0", "p3"}) },
		20*time.Second, 5*time.Millisecond, "the ones under 200 ms; p1 and p4 answer but are slower")
	require.Equal(t, []string{"p0", "p3"}, usedLazies(m, lazies))
	require.NotContains(t, m.OutboundsHistory("select"), "p1", "too slow: it rests")

	// selected by the user: used whatever its ping
	selector.selected = lazies[1]
	require.NoError(t, m.SignalChange("select"))
	require.Equal(t, []string{"p0", "p1", "p3"}, usedLazies(m, lazies))
	selector.selected = plain
	require.NoError(t, m.SignalChange("select"))
	require.Equal(t, []string{"p0", "p3"}, usedLazies(m, lazies))

	// a higher limit: the pings known already are taken again by it
	m.SetKeepTop(&option.KeepTopOptions{MaxDelay: badoption.Duration(time.Second), Batch: 5})
	require.Eventually(t, func() bool { return slices.Equal(keptLazies(m), []string{"p0", "p1", "p3", "p4"}) },
		20*time.Second, 5*time.Millisecond, "every one that answers is fast enough now")

	// without a limit and count 0 nothing is left out
	m.SetKeepTop(&option.KeepTopOptions{Batch: 5})
	require.Equal(t, all, usedLazies(m, lazies))
}
