package oomkiller

import (
	"runtime"
	"runtime/debug"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var hSink, hKept []byte

// Garbage the runtime frees before the limit is not memory the process needs.
func TestH_GarbageIsNotNeeded(t *testing.T) {
	CountGoMemoryOnly()
	defer goUsageOnly.Store(false)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(300 << 20))
	runtime.GC()
	kept := make([]byte, 20<<20)
	runtime.GC()
	before := hMemoryNeeded(400 << 20)
	require.Greater(t, before, uint64(20<<20), "what is in use counts")
	for range 50 {
		hSink = make([]byte, 1<<20)
	}
	hSink = nil
	require.Less(t, hMemoryNeeded(400<<20), before+(8<<20))
	require.Greater(t, hMemoryNeeded(200<<20), before+(40<<20), "nothing frees it in time")
	runtime.KeepAlive(kept)
}

// Memory that grows fast is not taken for garbage because a little of it was.
func TestH_CollectSeesARealGrowth(t *testing.T) {
	CountGoMemoryOnly()
	defer goUsageOnly.Store(false)
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(300 << 20))
	debug.FreeOSMemory()
	timer := &adaptiveTimer{timerConfig: timerConfig{memoryLimit: 400 << 20, policyMode: policyModeMemoryLimit}}
	timer.limitThresholds = computeLimitThresholds(400<<20, defaultSafetyMargin)
	grow := func(kept, garbage int) memorySample {
		debug.FreeOSMemory()
		timer.pressureBaseline, timer.pressureBaselineTime = readMemorySample(policyModeMemoryLimit), time.Now()
		hSink = make([]byte, garbage)
		for i := range hSink {
			hSink[i] = 1
		}
		hSink = nil
		hKept = make([]byte, kept)
		for i := range hKept {
			hKept[i] = 1
		}
		return readMemorySample(policyModeMemoryLimit)
	}
	defer func() { hKept = nil }()
	require.False(t, timer.hCollect(grow(40<<20, 4<<20), true), "nearly all of it is in use")
	hKept = nil
	require.True(t, timer.hCollect(grow(4<<20, 40<<20), true), "nearly all of it was garbage")
}
