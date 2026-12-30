package monitoring

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// The timer of the next look, up to an hour away, kept a closed box in memory.
func TestH_KeepTopTimerEndsWithTheMonitoring(t *testing.T) {
	m := new(OutboundMonitoring)
	m.keepTop.timer = time.AfterFunc(time.Hour, m.keepTopEvaluate)
	m.keepTopClose()
	require.False(t, m.keepTop.timer.Stop(), "it is stopped")
	m.keepTop.timer = nil
	m.keepTop.access.Lock()
	m.keepTopArmLocked(&m.keepTop) // of a test that ended meanwhile
	m.keepTop.access.Unlock()
	require.Nil(t, m.keepTop.timer)
}

// The looks and results that wait for a step when the monitoring closes do nothing after it: a
// queue of them does not hold the close, nor start tests in a closed box.
func TestH_KeepTopClosedTakesNoStep(t *testing.T) {
	m := newTestMonitor(t, nil, option.MonitoringOptions{KeepTop: &option.KeepTopOptions{Count: 1, Batch: 1}},
		newTopLazy("a", M.Socksaddr{}, -1), newTopLazy("b", M.Socksaddr{}, -1), newTopLazy("c", M.Socksaddr{}, -1))
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.Equal(t, []string{"a"}, m.keepTop.loaded)
	m.keepTopClose()
	setHistory(m, "a", 100, false, nil)
	m.keepTopNoted("a")
	require.Equal(t, []string{"a"}, m.keepTop.loaded, "not the next one")
}

// The timer set again while its look waits for a step adds no other look.
func TestH_KeepTopTimerLooksDoNotQueue(t *testing.T) {
	m := newTestMonitor(t, nil, option.MonitoringOptions{KeepTop: &option.KeepTopOptions{Count: 1, Batch: 1}},
		newTopLazy("a", M.Socksaddr{}, -1), newTopLazy("b", M.Socksaddr{}, -1))
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	m.keepTop.access.Lock()
	first := make(chan struct{})
	go func() { m.keepTopTimed(&m.keepTop); close(first) }()
	require.Eventually(t, m.keepTop.timerWaits.Load, 5*time.Second, time.Millisecond)
	m.keepTopTimed(&m.keepTop) // returns, though the step still goes on
	m.keepTop.access.Unlock()
	<-first
	require.False(t, m.keepTop.timerWaits.Load(), "the next look is taken")
}
