package stun

import (
	"testing"
	"time"
)

func TestH_ClampRTO(t *testing.T) {
	for latency, want := range map[time.Duration]time.Duration{
		10 * time.Millisecond:  minRTO,
		200 * time.Millisecond: 600 * time.Millisecond,
		800 * time.Millisecond: time.Second,
	} {
		if got := hClampRTO(latency); got != want {
			t.Errorf("latency %v: timeout %v, want %v", latency, got, want)
		}
	}
}
