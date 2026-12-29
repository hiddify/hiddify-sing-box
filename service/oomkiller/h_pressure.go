package oomkiller

import (
	"runtime/debug"
	"runtime/metrics"
	"time"

	"github.com/hiddify/dynbuf"
	"github.com/sagernet/sing-box/hiddify/h2window"
)

// hShareLimit has the buffers of the process share what is left of its own memory limit. Without
// one they go by the free memory of the system.
//
// The Go runtime's own limit counts too, when it is lower. Near it the runtime collects garbage all
// the time, which empties its pools of buffers, and they are garbage again: on a limit of 36 MB that
// took most of the CPU time.
func (t *adaptiveTimer) hShareLimit() {
	limit := t.memoryLimit
	if limit == 0 {
		return
	}
	dynbuf.Shared.SetLimit(min(limit, hReadMemory().goLimit), func() (free, spare uint64) {
		now, usage := hReadMemory(), MemoryUsage()
		needed := now.needed(usage, limit)
		t.hNotice(usage, needed)
		free = limit - min(limit, needed)
		if now.goLimit >= limit {
			return free, free
		}
		// a tenth stays for the garbage between two collections
		usable := now.goLimit - now.goLimit/10
		return free, min(free, usable-min(usable, now.goHeld-now.garbage))
	})
}

// hMemory is what the Go runtime tells: its limit, what it holds, and what of that it would free
// before the limit, garbage and pages it keeps to use again.
type hMemory struct{ goLimit, goHeld, garbage uint64 }

func hReadMemory() hMemory {
	samples := []metrics.Sample{
		{Name: "/gc/gomemlimit:bytes"},
		{Name: "/memory/classes/total:bytes"},
		{Name: "/memory/classes/heap/released:bytes"},
		{Name: "/memory/classes/heap/objects:bytes"},
		{Name: "/gc/heap/live:bytes"},
		{Name: "/memory/classes/heap/free:bytes"},
	}
	metrics.Read(samples)
	value := func(i int) uint64 { return samples[i].Value.Uint64() }
	held := value(1) - value(2)
	return hMemory{value(0), held, min(held, value(3)-min(value(3), value(4))+value(5))}
}

// needed is usage without the garbage. The runtime lets it pile up to its own limit, a few MB
// below, so with that counted the memory always looked almost full, and the buffers shrank for
// nothing. Where the runtime has no limit below this one, garbage does take the memory, and counts.
func (m hMemory) needed(usage, limit uint64) uint64 {
	if m.goLimit > limit {
		return usage
	}
	return usage - min(usage, m.garbage)
}

func hMemoryNeeded(limit uint64) uint64 { return hReadMemory().needed(MemoryUsage(), limit) }

// hCollect is tried first when connections are about to be closed for memory: it frees the garbage,
// and says whether that was enough. The runtime does so only at its own limit, which leaves out what
// the process holds besides, so garbage alone could reach the threshold, and ended good connections.
//
// When the memory only grows fast, it was garbage if at least half of the growth is gone. A few KB less
// would hide a real growth from the next looks, up to the limit.
func (t *adaptiveTimer) hCollect(before memorySample, byRate bool) bool {
	trigger := t.limitThresholds.trigger
	if trigger == 0 || hMemoryNeeded(t.memoryLimit) >= trigger {
		return false
	}
	debug.FreeOSMemory()
	after := readMemorySample(t.policyMode)
	if after.usage >= min(trigger, before.usage) {
		return false
	}
	t.access.Lock()
	defer t.access.Unlock()
	if byRate && before.usage-after.usage < (before.usage-min(before.usage, t.pressureBaseline.usage))/2 {
		return false
	}
	t.hasReset = false // there was none: the next time over the threshold counts at once
	if !t.pressureBaselineTime.IsZero() {
		t.pressureBaseline, t.pressureBaselineTime = after, time.Now()
	}
	return true
}

// hSeen is what a look at the memory finds in the runtime: what it tells, and what the process needs of
// sample. Without a memory limit nothing asks for it, and it is not read.
func (t *adaptiveTimer) hSeen(sample memorySample) (runtime hMemory, needed uint64) {
	if t.limitThresholds.trigger == 0 {
		return hMemory{}, sample.usage
	}
	runtime = hReadMemory()
	return runtime, runtime.needed(sample.usage, t.memoryLimit)
}

// hState is state, but not triggered for garbage that the runtime collects by itself, see goLimitFor. Another
// collection would only come on top, and closing connections would not help.
func (t *adaptiveTimer) hState(state pressureState, sample memorySample, needed uint64) pressureState {
	if state == pressureStateTriggered && t.limitThresholds.trigger > needed && sample.usage < hGarbageMost(t.memoryLimit, t.limitThresholds) {
		return pressureStateArmed
	}
	return state
}

// hTellPressure tells the rest of the process how short of memory it is, which is by what it needs: buffers
// that shrink do not make garbage less. The TUN's own stack gives its buffers back to the system after
// every packet under pressure.
func (t *adaptiveTimer) hTellPressure(state pressureState, needed uint64) {
	if t.limitThresholds.armed > 0 {
		state = min(state, nextPressureState(needed >= t.limitThresholds.trigger, needed >= t.limitThresholds.armed))
	}
	t.hStorePressure(state, state)
}

// hSetPressure is for a cleanup that has begun: the TUN lets go of what it can, whatever is needed.
func (t *adaptiveTimer) hSetPressure(state pressureState) {
	windows := state
	if t.limitThresholds.armed > 0 && hMemoryNeeded(t.memoryLimit) < t.limitThresholds.armed {
		windows = pressureStateNormal // only garbage: the windows have no part in that
	}
	t.hStorePressure(state, windows)
}

// hStorePressure sets the pressure for the TUN and for the windows of the connections. A poll may end after the
// timer was stopped: then it says nothing, or the pressure would stay until the next start.
//
// Armed is still 5 MB away from the reset. With the smallest windows already there, a download ran
// at a few Mbit/s for as long as the memory stayed high; no growth, and back to the first size, is
// enough.
func (t *adaptiveTimer) hStorePressure(state, windows pressureState) {
	t.access.Lock()
	defer t.access.Unlock()
	if t.timer == nil {
		return
	}
	t.pressure.Store(uint32(state.memoryPressure()))
	switch windows {
	case pressureStateArmed:
		h2window.SetMemoryPressure(h2window.PressureWarning)
	case pressureStateTriggered:
		h2window.SetMemoryPressure(h2window.PressureCritical)
	default:
		h2window.SetMemoryPressure(h2window.PressureNone)
	}
}

// idleReleaseInterval is for memory that is not known to have anything to give back.
const idleReleaseInterval = 15 * time.Second

// hReleaseInterval is the least time between two releases of idle memory. After connections closed
// there is something to free. Otherwise a release only follows a collection of the runtime, and with
// what an iPhone counts besides Go the memory is never low enough to stop that: every second
// collection was a forced one, on an idle VPN too.
func hReleaseInterval(shrank bool) time.Duration {
	if shrank {
		return defaultReleaseInterval
	}
	return idleReleaseInterval
}
