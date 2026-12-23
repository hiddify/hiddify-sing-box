package oomkiller

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-tun"

	"github.com/stretchr/testify/require"
)

// A poll that ends after the stop must not leave the pressure behind.
func TestH_NoPressureAfterStop(t *testing.T) {
	var pressure atomic.Uint32
	timer := &adaptiveTimer{pressure: &pressure, timer: time.NewTimer(time.Hour)}
	timer.hSetPressure(pressureStateArmed)
	require.EqualValues(t, tun.MemoryPressureWarning, pressure.Load())
	timer.hSetPressure(pressureStateTriggered)
	require.EqualValues(t, tun.MemoryPressureCritical, pressure.Load())
	timer.stop()
	pressure.Store(uint32(tun.MemoryPressureNone))
	timer.hSetPressure(pressureStateTriggered)
	require.EqualValues(t, tun.MemoryPressureNone, pressure.Load())
}
