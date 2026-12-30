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

// A group's best are its answering outbounds, fastest first, then the untested, then the ones
// that timed out; only the lazy ones keep top manages count, and a count of 0 is 1.
func TestH_KeepTopGroupBest(t *testing.T) {
	order := []string{"a", "b", "c", "d", "e"}
	places := map[string]int{}
	for i, tag := range order {
		places[tag] = i
	}
	pings := map[string]*topPing{
		"a": {Delay: timeoutPing},
		"b": {Delay: 300},
		"d": {Delay: 100},
	}
	best := func(count int, outbounds ...string) []string {
		return newTopGroup(option.KeepTopGroupOptions{Outbounds: outbounds, Count: count}, order, places).best(pings)
	}
	require.Equal(t, []string{"d", "b"}, best(2, "a", "b", "c", "d", "e"))
	require.Equal(t, []string{"d", "b", "c", "e"}, best(4, "a", "b", "c", "d", "e"))
	require.Equal(t, []string{"c"}, best(0, "a", "c", "e"), "untested before timed out, in the config's order")
	require.Equal(t, []string{"d", "c"}, best(2, "e", "d", "c", "d", "c"), "each once, whatever the group's order")
	require.Equal(t, []string{"a", "b"}, best(3, "a", "b", "plain"), "only the managed ones, and all of them when they fit")
}

// With a group, keep top uses the count fastest of all and, beside them, the fastest of the group,
// though it is slower than the kept ones: only that one of the group, not all of it.
func TestH_KeepTopGroupKeepsItsFastest(t *testing.T) {
	link, addr := slowServer(t)
	delays := []int64{10, 20, 400, 150, 60, 250}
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
	group := option.KeepTopGroupOptions{Outbounds: []string{"p2", "p3", "p5"}, Count: 1}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		URLs:           []string{link},
		Interval:       badoption.Duration(time.Hour),
		DebounceWindow: badoption.Duration(10 * time.Millisecond),
		URLTestTimeout: badoption.Duration(2 * time.Second),
		KeepTop:        &option.KeepTopOptions{Count: 2, Batch: 10, Groups: []option.KeepTopGroupOptions{group}},
	}, outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	require.Eventually(t, func() bool {
		return keptLazies(m) != nil && slices.Equal(usedLazies(m, lazies), []string{"p0", "p1", "p3"})
	}, 20*time.Second, 5*time.Millisecond, "the two fastest, and the group's fastest")

	// the group's one stops answering: the next of the group takes its place
	lazies[3].delay.Store(-1)
	require.NoError(t, m.TestNow("p3"))
	require.Eventually(t, func() bool {
		return slices.Equal(usedLazies(m, lazies), []string{"p0", "p1", "p5"})
	}, 20*time.Second, 5*time.Millisecond)

	// without the group, only the two fastest
	m.SetKeepTop(&option.KeepTopOptions{Count: 2, Batch: 10})
	require.Eventually(t, func() bool {
		return slices.Equal(usedLazies(m, lazies), []string{"p0", "p1"})
	}, 20*time.Second, 5*time.Millisecond)
}
