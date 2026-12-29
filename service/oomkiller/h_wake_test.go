package oomkiller

import (
	"context"
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hiddify/dynbuf"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

type hResetNetwork struct {
	adapter.NetworkManager
	resets atomic.Int32
}

func (n *hResetNetwork) ReleaseMemory(context.Context) { n.resets.Add(1) }

// hSleepingTimer has 40 MB left, and looks at them in 10 seconds again.
func hSleepingTimer(t *testing.T) (*adaptiveTimer, *hResetNetwork) {
	CountGoMemoryOnly()
	debug.FreeOSMemory()
	network := &hResetNetwork{}
	config, err := buildTimerConfig(option.OOMKillerServiceOptions{}, MemoryUsage()+40<<20, policyModeMemoryLimit, false)
	require.NoError(t, err)
	timer := newAdaptiveTimer(log.NewNOPFactory().NewLogger("oom"), network, &hConnections{}, nil, nil, new(atomic.Uint32), config)
	timer.hShareLimit()
	timer.start(nil)
	t.Cleanup(func() {
		timer.stop()
		dynbuf.Shared.SetLimit(0, nil)
		goUsageOnly.Store(false)
	})
	require.Eventually(t, func() bool { return hInterval(timer) == defaultMaxInterval }, time.Second, 10*time.Millisecond)
	return timer, network
}

func hInterval(t *adaptiveTimer) time.Duration {
	t.access.Lock()
	defer t.access.Unlock()
	return t.currentInterval
}

// Uploads filled the memory of an iPhone's VPN in two seconds, while the timer slept for ten.
func TestH_NearlyFullMemoryWakesTheTimer(t *testing.T) {
	for _, test := range []struct {
		name  string
		moves func(*adaptiveTimer) // what goes on meanwhile
	}{
		{"data moves", func(*adaptiveTimer) { dynbuf.Shared.Check() }},
		{"iOS warns", func(timer *adaptiveTimer) { timer.hWarned(MemoryUsage()) }},
	} {
		t.Run(test.name, func(t *testing.T) {
			timer, network := hSleepingTimer(t)
			held := hHold(5, 8<<20)
			require.Eventually(t, func() bool {
				test.moves(timer)
				return network.resets.Load() > 0
			}, 3*time.Second, 20*time.Millisecond, "it slept while the memory ran full")
			runtime.KeepAlive(held)
		})
	}
}

// A VPN that carries data with memory to spare does not keep the timer awake.
func TestH_EnoughMemoryLetsTheTimerSleep(t *testing.T) {
	timer, network := hSleepingTimer(t)
	held := hHold(2, 8<<20)
	for range 30 {
		dynbuf.Shared.Check()
		time.Sleep(20 * time.Millisecond)
	}
	require.Equal(t, defaultMaxInterval, hInterval(timer))
	require.Zero(t, network.resets.Load())
	runtime.KeepAlive(held)
}
