package oomkiller

// Far from the limit the timer looks at the memory every 10 seconds only, so that a VPN at rest is not woken for
// it. Uploads over LTE filled the 50 MB of an iPhone in two: the timer slept through that, and iOS ended the VPN
// (hiddify-app#3135). Two others see it in time and wake it, for nothing while no data moves:
//
//   - dynbuf, which reads the memory four times a second while data moves (hShareLimit);
//   - iOS, which warns at 40 MB. Shortly after a cleanup its warning is not worth another one (systemWarnings),
//     but it is worth a look.

// hWake has the timer look at the memory now, and often for a while.
func (t *adaptiveTimer) hWake() {
	t.access.Lock()
	defer t.access.Unlock()
	t.hWakeLocked()
}

func (t *adaptiveTimer) hWakeLocked() {
	if t.timer == nil {
		return
	}
	t.currentInterval = t.minInterval / 2 // it is doubled at every look while the memory is not nearly full
	t.timer.Reset(0)
}

// hNotice wakes the timer when the memory is nearly full, unless it looks often already. It runs wherever data
// moves, also under the locks of a connection: it must not close any itself.
func (t *adaptiveTimer) hNotice(usage uint64) {
	if t.limitThresholds.armed == 0 || usage < t.limitThresholds.armed {
		return
	}
	t.access.Lock()
	defer t.access.Unlock()
	if t.currentInterval > t.minInterval {
		t.hWakeLocked()
	}
}
