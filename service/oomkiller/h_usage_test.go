package oomkiller

import (
	"runtime/debug"
	"testing"

	"github.com/sagernet/sing/common/memory"
)

// The footprint of a process with 256 MB outside the engine is not the engine's memory: after
// CountGoMemoryOnly, the sample follows the Go runtime alone, up and down.
func TestH_CountGoMemoryOnly(t *testing.T) {
	t.Cleanup(func() { goUsageOnly.Store(false) })
	CountGoMemoryOnly()
	debug.FreeOSMemory()
	before := readMemorySample(policyModeMemoryLimit).usage
	held := make([]byte, 64<<20)
	for i := 0; i < len(held); i += 4096 {
		held[i] = 1
	}
	during := readMemorySample(policyModeMemoryLimit).usage
	if during < before+60<<20 {
		t.Fatalf("64 MB of heap not counted: %d -> %d", before, during)
	}
	if held[0] != 1 {
		t.Fatal("unreachable")
	}
	held = nil
	debug.FreeOSMemory()
	if after := readMemorySample(policyModeMemoryLimit).usage; after > during-60<<20 {
		t.Fatalf("returned memory still counted: %d -> %d", during, after)
	}
	goUsageOnly.Store(false)
	if total := memory.Total(); total > 0 && MemoryUsage() < total/2 {
		t.Fatalf("the footprint is not counted by default: %d, footprint %d", MemoryUsage(), total)
	}
}
