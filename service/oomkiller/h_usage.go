package oomkiller

import (
	"runtime/metrics"
	"sync/atomic"

	"github.com/sagernet/sing/common/memory"
)

var goUsageOnly atomic.Bool

// CountGoMemoryOnly makes MemoryUsage, and with it the killer and its reports, count only what
// the Go runtime holds, not the process's footprint. It is for a process whose footprint is
// mostly not the engine's: one that runs the engine inside a larger program, and still has to
// behave as if the engine were held to the memory limit on its own. Call it before the service
// starts.
func CountGoMemoryOnly() {
	goUsageOnly.Store(true)
}

// MemoryUsage is what the memory limit is compared with: the process's footprint, or after
// CountGoMemoryOnly the memory the Go runtime got from the system and has not returned.
func MemoryUsage() uint64 {
	if !goUsageOnly.Load() {
		return memory.Total()
	}
	samples := []metrics.Sample{
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
	}
	metrics.Read(samples)
	return samples[0].Value.Uint64() - samples[1].Value.Uint64()
}
