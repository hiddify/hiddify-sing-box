package oomkiller

import (
	"math"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/require"
)

// What the process holds besides Go counts for iOS, so the runtime gets that much less.
func TestH_GoLimitLeavesRoomForTheRest(t *testing.T) {
	const mb = 1 << 20
	thresholds := computeLimitThresholds(50*mb, defaultSafetyMargin)
	limit := func(usage, held uint64) int64 {
		return goLimitFor(50*mb, thresholds, usage, hMemory{goHeld: held, garbage: held / 4}, thresholds.armed)
	}
	// measured on an iPhone 6s Plus: with 40 MB for Go it could reach 54
	require.EqualValues(t, 28.5*mb, limit(38*mb, 24*mb))
	for outside := uint64(3); outside <= 17; outside++ {
		require.LessOrEqual(t, limit((20+outside)*mb, 20*mb)+int64(outside*mb), int64(thresholds.trigger))
	}
	require.EqualValues(t, 30*mb, goLimitFor(50*mb, thresholds, 43*mb, hMemory{goHeld: 29 * mb, garbage: 3 * mb}, thresholds.armed),
		"a runtime that needs more gets room for garbage")
	require.EqualValues(t, 31*mb, goLimitFor(50*mb, thresholds, 43*mb, hMemory{goHeld: 29 * mb}, thresholds.armed), "up to the trigger")
	require.EqualValues(t, 32.5*mb, goLimitFor(50*mb, thresholds, 44.5*mb, hMemory{goHeld: 30.5 * mb}, thresholds.armed), "above it only for the least room")
	require.EqualValues(t, 33.5*mb, goLimitFor(50*mb, thresholds, 47*mb, hMemory{goHeld: 33 * mb}, thresholds.armed), "and never all of what is left")
	require.EqualValues(t, 40*mb, limit(20*mb, 20*mb), "never more than was set")
	require.EqualValues(t, 40*mb, limit(20*mb, 25*mb), "read at two moments")
	require.EqualValues(t, 25*mb, limit(80*mb, 20*mb), "and never too little to work with")
}

func TestH_GoLimitBetweenRuns(t *testing.T) {
	const mb = 1 << 20
	defer debug.SetMemoryLimit(debug.SetMemoryLimit(40 * mb))
	thresholds := computeLimitThresholds(50*mb, defaultSafetyMargin)
	var limit goLimit
	limit.start(50 * mb)
	require.True(t, limit.update(50*mb, thresholds, 38*mb, hMemory{goHeld: 24 * mb, garbage: 6 * mb}))
	require.EqualValues(t, 28.5*mb, debug.SetMemoryLimit(-1))
	require.False(t, limit.update(50*mb, thresholds, 38*mb+1000, hMemory{goHeld: 24 * mb, garbage: 6 * mb}), "not for a few KB")
	limit.stop()
	between := debug.SetMemoryLimit(-1)
	require.InEpsilon(t, goLimitFor(50*mb, thresholds, MemoryUsage(), hReadMemory(), 40*mb), between, 0.05, "between two runs the rest of the process still counts")
	limit.start(50 * mb)
	require.EqualValues(t, 40*mb, limit.initial, "the next run may go as high as the first")
	require.EqualValues(t, between, limit.current)
	limit.stop()

	// turned off by the user, before or while it runs
	limit.start(50 * mb)
	debug.SetMemoryLimit(math.MaxInt64)
	require.False(t, limit.update(50*mb, thresholds, 38*mb, hMemory{goHeld: 24 * mb, garbage: 6 * mb}))
	limit.stop()
	limit.start(50 * mb)
	require.False(t, limit.update(50*mb, thresholds, 38*mb, hMemory{goHeld: 24 * mb, garbage: 6 * mb}))
	limit.stop()
	require.EqualValues(t, int64(math.MaxInt64), debug.SetMemoryLimit(-1))
}
