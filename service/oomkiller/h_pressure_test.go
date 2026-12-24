package oomkiller

import (
	"runtime"
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/require"
)

var hSink []byte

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
