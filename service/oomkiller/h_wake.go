package oomkiller

import "time"

// Far from the limit the timer looks at the memory every 10 seconds only, so that a VPN at rest is not woken for
// it. Uploads over LTE filled the 50 MB of an iPhone in two: the timer slept through that, and iOS ended the VPN
// (hiddify-app#3135). Two others see it in time and wake it, for nothing while no data moves:
//
//   - dynbuf, which reads the memory four times a second while data moves (hShareLimit);
//   - iOS, which warns at 40 MB. Shortly after a cleanup its warning is not worth another one (systemWarnings),
//     but it is worth a look when the memory grew.
//
// Close to the limit the timer looks ten times a second. A VPN whose servers need that much is there all day, and
// the looks alone doubled the processor time it took while nobody used the phone (hiddify-app#3147). So while the
// memory does not grow the looks become fewer, down to one every restedInterval, and nobody wakes the timer for what
// it has seen.
const (
	restedInterval = 500 * time.Millisecond
	// restedGrowth is what counts as growth, more than the numbers move by themselves.
	restedGrowth = 256 * 1024
)

type hRest struct {
	rested   time.Duration // the time between two looks while the memory is short, 0 while it is not
	restedAt uint64        // the least that was needed meanwhile, see hMemory.needed
	seen     uint64        // what the process held at the last look
}

// hRested is when to look again: interval, or later while the memory is short and does not grow. It is
// called with the lock held. Without a memory limit the timer goes by what the system has free, which others
// may take at any moment.
func (t *adaptiveTimer) hRested(interval time.Duration, usage, needed uint64) time.Duration {
	t.seen = usage
	if interval > t.minInterval || t.limitThresholds.trigger == 0 { // it is not short, or not by this
		t.rested = 0
		return interval
	}
	if t.rested == 0 || needed > t.restedAt+restedGrowth {
		t.rested, t.restedAt = interval, needed
		return interval
	}
	t.rested = min(2*t.rested, max(min(restedInterval, t.maxInterval), interval))
	t.restedAt = min(t.restedAt, needed)
	t.currentInterval = t.rested
	return t.rested
}

// hWarned is for a warning of iOS that is not worth a cleanup; the process held usage then. While the whole
// device is short of memory, iOS repeats it more than once a second, whatever this process does.
func (t *adaptiveTimer) hWarned(usage uint64) {
	t.access.Lock()
	defer t.access.Unlock()
	if usage > t.seen+restedGrowth {
		t.hWakeLocked()
	}
}

// hWakeLocked has the timer look at the memory now, and often for a while.
func (t *adaptiveTimer) hWakeLocked() {
	if t.timer == nil {
		return
	}
	t.currentInterval = t.minInterval / 2 // it is doubled at every look while the memory is not nearly full
	t.timer.Reset(0)
}

// hNotice wakes the timer when the memory is nearly full, unless it looks often already or has seen as much. It
// runs wherever data moves, also under the locks of a connection: it must not close any itself.
func (t *adaptiveTimer) hNotice(usage, needed uint64) {
	if t.limitThresholds.armed == 0 || usage < t.limitThresholds.armed {
		return
	}
	t.access.Lock()
	defer t.access.Unlock()
	if t.rested > 0 && needed <= t.restedAt+restedGrowth && usage < hGarbageMost(t.memoryLimit, t.limitThresholds) {
		return
	}
	if t.currentInterval > t.minInterval {
		t.hWakeLocked()
	}
}
