package monitoring

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// lazyThrough is a lazy outbound that goes through others.
type lazyThrough struct {
	*topLazy
	through []string
}

func (l *lazyThrough) Dependencies() []string { return l.through }

// A lazy outbound that is there only for others to go through (keep_top.helpers) is never one of the
// fastest, however fast it is, and takes no place of theirs: it is used while one that goes through
// it is.
func TestH_KeepTopHelpers(t *testing.T) {
	link, addr := slowServer(t)
	helper, idle := newTopLazy("helper", addr, 1), newTopLazy("idle", addr, 1)
	fast := &lazyThrough{topLazy: newTopLazy("fast", addr, 40), through: []string{"helper"}}
	slow := &lazyThrough{topLazy: newTopLazy("slow", addr, 400), through: []string{"idle"}}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		URLs:           []string{link},
		Interval:       badoption.Duration(time.Hour),
		DebounceWindow: badoption.Duration(10 * time.Millisecond),
		URLTestTimeout: badoption.Duration(2 * time.Second),
		KeepTop:        &option.KeepTopOptions{Count: 1, Batch: 2, Helpers: []string{"helper", "idle"}},
	}, helper, idle, fast, slow)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	require.Eventually(t, func() bool { return keptLazies(m) != nil }, 20*time.Second, 5*time.Millisecond)
	require.Equal(t, []string{"fast"}, keptLazies(m), "the fastest that is no helper")
	require.False(t, m.Parked("helper"), "fast goes through it")
	require.True(t, m.Parked("idle"), "nothing in use goes through it")

	m.SetKeepTop(&option.KeepTopOptions{Count: 1, Batch: 2})
	require.Eventually(t, func() bool {
		kept := keptLazies(m)
		return len(kept) == 1 && kept[0] != "fast"
	}, 20*time.Second, 5*time.Millisecond, "no helpers any more: they are chosen from too")
}
