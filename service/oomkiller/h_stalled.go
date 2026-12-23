package oomkiller

import (
	"runtime"
	"time"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/byteformats"
)

const (
	defaultStalledTimeout = 10 * time.Second
	// stalledReleaseDelay lets the copies of the closed connections end and let go of their buffers.
	stalledReleaseDelay = 50 * time.Millisecond
	// stalledWorthwhile is the least that closing them has to free to stand in for a reset.
	stalledWorthwhile = 1024 * 1024
)

// stalledConnections is what the connection manager can do about connections whose app does not
// take its download (route/h_stalled.go).
type stalledConnections interface {
	WatchStalledConnections()
	CloseStalledConnections(timeout time.Duration) int
}

// hWatchStalled makes the connection manager watch for stalled connections, in low-memory mode.
func (t *adaptiveTimer) hWatchStalled() {
	manager, ok := t.connections.(stalledConnections)
	if !ok || !common.LowMemory || t.killerDisabled || t.stalledTimeout < 0 {
		return
	}
	manager.WatchStalledConnections()
	t.stalled = manager
}

// hCloseStalled is tried when the network is about to be reset for memory, which ends every
// connection: it closes the stalled ones, the longest stalled first, and says whether that freed
// enough to leave the others alone.
func (t *adaptiveTimer) hCloseStalled(before memorySample) bool {
	if t.stalled == nil {
		return false
	}
	closed := 0
	for {
		n := t.stalled.CloseStalledConnections(t.stalledTimeout)
		if n == 0 {
			if closed > 0 {
				t.logger.Warn("closing ", closed, " stalled connections did not free enough memory")
			}
			return false
		}
		closed += n
		time.Sleep(stalledReleaseDelay)
		runtime.GC() // a sync.Pool, where the buffers went, keeps them over one collection
		t.releaseMemory()
		after := readMemorySample(t.policyMode)
		if !t.belowTrigger(after) || after.usage+stalledWorthwhile > before.usage {
			continue
		}
		t.logger.Warn("memory threshold reached, closed ", closed, " stalled connections, usage: ",
			byteformats.FormatMemoryBytes(before.usage), " -> ", byteformats.FormatMemoryBytes(after.usage))
		t.access.Lock()
		t.hasReset = false // there was none: the next time over the threshold counts at once
		t.access.Unlock()
		return true
	}
}
