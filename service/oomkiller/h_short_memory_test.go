package oomkiller

import (
	"runtime"
	"runtime/debug"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hiddify/dynbuf"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-tun"

	"github.com/stretchr/testify/require"
)

// hLooked counts the looks of a timer: each asks once for the number of connections.
type hLooked struct {
	hConnections
	looks atomic.Int64
}

func (c *hLooked) Count() int { c.looks.Add(1); return 0 }

// hShortTimer is a VPN that needs all but left of its 60 MB and more, and does not grow. The runtime has the limit
// that the VPN of an iPhone gives it.
func hShortTimer(t *testing.T, left uint64) (*adaptiveTimer, *hLooked, *hResetNetwork) {
	CountGoMemoryOnly()
	percent, runtimeLimit := debug.SetGCPercent(DefaultAppleNetworkExtensionGCPercent), debug.SetMemoryLimit(-1)
	held := hHold(1, 40<<20)
	debug.FreeOSMemory()
	limit := MemoryUsage() + left
	SetRuntimeMemoryLimit(limit)
	looked, network := &hLooked{}, &hResetNetwork{}
	config, err := buildTimerConfig(option.OOMKillerServiceOptions{}, limit, policyModeMemoryLimit, false)
	require.NoError(t, err)
	timer := newAdaptiveTimer(log.NewNOPFactory().NewLogger("oom"), network, looked, nil, nil, new(atomic.Uint32), config)
	timer.hShareLimit()
	timer.start(nil)
	t.Cleanup(func() {
		timer.stop()
		dynbuf.Shared.SetLimit(0, nil)
		debug.SetGCPercent(percent)
		debug.SetMemoryLimit(runtimeLimit)
		goUsageOnly.Store(false)
		runtime.KeepAlive(held)
	})
	return timer, looked, network
}

// hTrickle is a phone nobody uses: a little is allocated a hundred times a second, for d.
func hTrickle(d time.Duration, also func()) {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		hSink = make([]byte, 4<<10)
		also()
	}
}

// The runtime had no room for garbage left when the VPN needed almost all of its memory, and collected as often as
// anything was allocated: 20 times a second with nothing to do, 240 with two uploads, for as long as it ran.
func TestH_NearlyFullMemoryIsNotCollectedAllTheTime(t *testing.T) {
	_, _, network := hShortTimer(t, defaultSafetyMargin+512<<10)
	hTrickle(time.Second, func() {}) // the limit settles
	before := readGCCycles()
	hTrickle(3*time.Second, func() {})
	require.LessOrEqual(t, readGCCycles()-before, uint64(6))
	require.Zero(t, network.resets.Load(), "it did not need all of it")
}

// A VPN that is short of memory for good is looked at less, also while data moves, and often again once it grows.
func TestH_ShortMemoryThatDoesNotGrowIsLookedAtLess(t *testing.T) {
	timer, looked, _ := hShortTimer(t, 8<<20)
	hTrickle(time.Second, func() {})
	require.Equal(t, tun.MemoryPressureWarning, tun.MemoryPressure(timer.pressure.Load()))
	before := looked.looks.Load()
	hTrickle(3*time.Second, func() {
		dynbuf.Shared.Check()
		timer.hWarned(MemoryUsage())
	})
	require.LessOrEqual(t, looked.looks.Load()-before, int64(12), "ten times a second")

	held := hHold(1, 1<<20)
	require.Eventually(t, func() bool { return hInterval(timer) == timer.minInterval }, time.Second, time.Millisecond)
	runtime.KeepAlive(held)
}

// Garbage is no reason for the TUN to give its buffers away, nor for closing connections.
func TestH_GarbageIsNoPressure(t *testing.T) {
	const mb = 1 << 20
	timer := &adaptiveTimer{timerConfig: timerConfig{memoryLimit: 50 * mb}, pressure: new(atomic.Uint32), timer: time.NewTimer(time.Hour)}
	timer.limitThresholds = computeLimitThresholds(50*mb, defaultSafetyMargin)
	look := func(usage, needed uint64) (pressureState, tun.MemoryPressure) {
		sample := memorySample{usage: usage}
		state := timer.hState(nextPressureState(usage >= timer.limitThresholds.trigger, usage >= timer.limitThresholds.armed), sample, needed)
		timer.hTellPressure(state, needed)
		return state, tun.MemoryPressure(timer.pressure.Load())
	}
	for _, test := range []struct {
		usage, needed uint64
		state         pressureState
		pressure      tun.MemoryPressure
	}{
		{38 * mb, 36 * mb, pressureStateNormal, tun.MemoryPressureNone},
		{42 * mb, 38 * mb, pressureStateArmed, tun.MemoryPressureNone},
		{42 * mb, 41 * mb, pressureStateArmed, tun.MemoryPressureWarning},
		{46 * mb, 44 * mb, pressureStateArmed, tun.MemoryPressureWarning},
		{46 * mb, 45 * mb, pressureStateTriggered, tun.MemoryPressureCritical},
		{48 * mb, 44 * mb, pressureStateTriggered, tun.MemoryPressureWarning}, // the runtime was to collect it before
	} {
		state, pressure := look(test.usage, test.needed)
		require.Equal(t, test.state, state, test)
		require.Equal(t, test.pressure, pressure, test)
	}
}
