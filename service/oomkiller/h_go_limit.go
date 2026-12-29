package oomkiller

import (
	"math"
	"runtime/debug"
	"sync"
	"time"
)

const (
	goLimitStep     = 256 * 1024
	goLimitInterval = time.Second
	goLimitRoom     = 4 * 1024 * 1024
	// goLimitLeastRoom is what the runtime gets for garbage in any case. It keeps 1 MB of it back itself.
	goLimitLeastRoom = 2 * 1024 * 1024
)

// goLimit keeps the limit of the Go runtime in step with what the process holds besides it: the
// binary's own data, the platform's libraries, the stacks of the threads. The memory limit counts
// that too. On an iPhone it is 14 MB, so a runtime limit of 40 MB let the process reach 54 MB, and
// iOS ended it at 50, mostly with garbage.
type goLimit struct {
	memoryLimit      uint64
	initial, current int64
}

// fitted is the limit SetRuntimeMemoryLimit or stop has set, and the most it may become.
var fitted struct {
	sync.Mutex
	limit, initial int64
}

func setFitted(memoryLimit, initial uint64) {
	fitted.Lock()
	defer fitted.Unlock()
	fitted.initial = int64(initial)
	fitted.limit = goLimitFor(memoryLimit, computeLimitThresholds(memoryLimit, defaultSafetyMargin), MemoryUsage(), hReadMemory(), initial)
	debug.SetMemoryLimit(fitted.limit)
}

// SetRuntimeMemoryLimit sets the limit of the Go runtime for a process with this memory limit, while
// no timer keeps it in step: as the core starts, and between two runs. RuntimeMemoryLimit is the most
// it can be; set at that, the start of a new profile right after another one filled it with garbage,
// and iOS ended the VPN.
func SetRuntimeMemoryLimit(memoryLimit uint64) {
	setFitted(memoryLimit, RuntimeMemoryLimit(memoryLimit))
}

// start takes the limit that is set as the most the runtime may have. It does nothing when there is
// none below the memory limit: then nobody asked for it, or the user turned it off.
func (l *goLimit) start(memoryLimit uint64) {
	*l = goLimit{}
	limit := debug.SetMemoryLimit(-1)
	if memoryLimit == 0 || limit == math.MaxInt64 || uint64(limit) > memoryLimit {
		return
	}
	l.memoryLimit, l.initial, l.current = memoryLimit, limit, limit
	fitted.Lock()
	defer fitted.Unlock()
	if limit == fitted.limit {
		l.initial = fitted.initial
	}
}

// update sets the limit for what the process holds now. It says whether that changed.
func (l *goLimit) update(memoryLimit uint64, thresholds pressureThresholds, usage uint64, runtime hMemory) bool {
	if l.initial == 0 || debug.SetMemoryLimit(-1) != l.current {
		return false // off, or someone else has set it since
	}
	limit := goLimitFor(memoryLimit, thresholds, usage, runtime, uint64(l.initial))
	if difference := limit - l.current; difference > -goLimitStep && difference < goLimitStep {
		return false
	}
	l.current = limit
	debug.SetMemoryLimit(limit)
	return true
}

func (l *goLimit) stop() {
	if l.initial != 0 && debug.SetMemoryLimit(-1) == l.current {
		setFitted(l.memoryLimit, uint64(l.initial))
	}
	*l = goLimit{}
}

// goLimitFor is what is left for the runtime halfway between the armed and the trigger threshold, or
// up to the trigger when it needs that to have some room for garbage: close to its limit it collects
// all the time, 70 times a second with a profile of 1,500 proxies. It is never under half of the
// memory limit: then closing connections, which the timer does, is the better way out.
//
// Some room it gets in any case, goLimitLeastRoom, also above the trigger. Without any it collected up to 240
// times a second, at most of a processor's time, and never came to an end: that alone kept the memory just
// under the trigger, so no connection was closed (hiddify-app#3147). Half of the safety margin stays
// free for the rest of the process.
func goLimitFor(memoryLimit uint64, thresholds pressureThresholds, usage uint64, runtime hMemory, initial uint64) int64 {
	outside := usage - min(usage, runtime.goHeld)
	needed := runtime.goHeld - runtime.garbage
	target := (thresholds.armed + thresholds.trigger) / 2
	limit := max(target-min(target, outside), needed+goLimitRoom)
	limit = min(limit, thresholds.trigger-min(thresholds.trigger, outside))
	limit = min(initial, max(memoryLimit/2, limit))
	most := hGarbageMost(memoryLimit, thresholds)
	return int64(max(limit, min(needed+goLimitLeastRoom, most-min(most, outside))))
}

// hGarbageMost is how much the process may hold with the garbage that the runtime collects by itself.
func hGarbageMost(memoryLimit uint64, thresholds pressureThresholds) uint64 {
	return thresholds.trigger + (memoryLimit-thresholds.trigger)/2
}

// hUpdateGoLimit runs at each look at the memory. After a change the next look is soon: the rest of
// the process grows most while a profile starts.
func (t *adaptiveTimer) hUpdateGoLimit(sample memorySample, runtime hMemory) {
	if t.limitThresholds.trigger == 0 {
		return
	}
	t.access.Lock()
	defer t.access.Unlock()
	if t.timer == nil {
		return
	}
	if t.goLimit.update(t.memoryLimit, t.limitThresholds, sample.usage, runtime) && t.currentInterval > goLimitInterval {
		t.currentInterval = goLimitInterval
		t.timer.Reset(goLimitInterval)
	}
}
