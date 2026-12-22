package monitoring

import (
	"fmt"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// Servers that answer nothing, at the front of a list, do not hold the first one that works for
// their whole timeout, with keep top and without; and no more than silentFactor times the workers
// are tested at once.
func TestH_SilentServersDoNotHoldTheSearch(t *testing.T) {
	for _, keepTop := range []*option.KeepTopOptions{nil, {Count: 2, Batch: 2}} {
		t.Run(fmt.Sprint("keep top ", keepTop != nil), func(t *testing.T) {
			link, addr := slowServer(t)
			var lazies []*topLazy
			var outbounds []adapter.Outbound
			var all []string
			for i := range 7 {
				delay := int64(time.Hour / time.Millisecond) // silent
				if i == 5 {
					delay = 10
				}
				lazy := newTopLazy(fmt.Sprint("p", i), addr, delay)
				lazies = append(lazies, lazy)
				outbounds = append(outbounds, lazy)
				all = append(all, lazy.tag)
			}
			outbounds = append(outbounds, &fakeGroup{fakeOutbound: fakeOutbound{tag: "group"}, all: all})
			m := newTestMonitor(t, nil, option.MonitoringOptions{
				URLs:           []string{link},
				Interval:       badoption.Duration(time.Hour),
				Workers:        2,
				URLTestTimeout: badoption.Duration(8 * time.Second),
				KeepTop:        keepTop,
			}, outbounds...)
			require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
			start := time.Now()
			require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
			works := func() bool {
				state := m.reg().outbounds["p5"]
				state.mu.Lock()
				defer state.mu.Unlock()
				return state.workedLocked()
			}
			require.Eventually(t, works, 15*time.Second, 5*time.Millisecond)
			require.Less(t, time.Since(start), 6*time.Second, "found before the first silent ones timed out")
			require.LessOrEqual(t, len(m.silentTests), 4)
			for _, lazy := range lazies {
				require.LessOrEqual(t, lazy.tests.Load(), int32(1), lazy.tag)
			}
		})
	}
}
