package oomkiller

import (
	"github.com/sagernet/sing-box/hiddify/dynbuf"
	"github.com/sagernet/sing-box/hiddify/h2window"
)

// hShareLimit has the buffers of the process share what is left of its own memory limit. Without
// one they go by the free memory of the system.
func hShareLimit(config timerConfig) {
	dynbuf.Shared.SetLimit(config.memoryLimit, MemoryUsage)
}

// hSetPressure tells the rest of the process how short of memory it is. A poll may end after the
// timer was stopped: then it says nothing, or the pressure would stay until the next start.
//
// Armed is still 5 MB away from the reset. With the smallest windows already there, a download ran
// at a few Mbit/s for as long as the memory stayed high; no growth, and back to the first size, is
// enough.
func (t *adaptiveTimer) hSetPressure(state pressureState) {
	t.access.Lock()
	defer t.access.Unlock()
	if t.timer == nil {
		return
	}
	t.pressure.Store(uint32(state.memoryPressure()))
	switch state {
	case pressureStateArmed:
		h2window.SetMemoryPressure(h2window.PressureWarning)
	case pressureStateTriggered:
		h2window.SetMemoryPressure(h2window.PressureCritical)
	default:
		h2window.SetMemoryPressure(h2window.PressureNone)
	}
}
