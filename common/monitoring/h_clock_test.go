package monitoring

import (
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// Every outbound failed because of the device's wrong clock, and keep top waits before it goes
// through them again: once the clock is corrected it does so at once, the ones at rest included.
func TestH_ClockChangedStartsThePickOver(t *testing.T) {
	link, addr := slowServer(t)
	var lazies []*topLazy
	var outbounds []adapter.Outbound
	for _, tag := range []string{"p0", "p1", "p2"} {
		lazy := newTopLazy(tag, addr, -1)
		lazies = append(lazies, lazy)
		outbounds = append(outbounds, lazy)
	}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		URLs: []string{link}, Interval: badoption.Duration(time.Hour), URLTestTimeout: badoption.Duration(2 * time.Second),
		KeepTop: &option.KeepTopOptions{Count: 1, Batch: 2},
	}, outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	require.Eventually(t, func() bool {
		m.keepTop.access.Lock()
		defer m.keepTop.access.Unlock()
		return m.keepTop.round == 1
	}, 20*time.Second, 5*time.Millisecond, "none answered")
	require.True(t, m.Parked("p2"))

	lazies[2].delay.Store(20) // answers with the right time, and is at rest
	m.ClockChanged()
	require.Eventually(t, func() bool { return slices.Equal(keptLazies(m), []string{"p2"}) }, 10*time.Second, 5*time.Millisecond)
}
