package kcp

import "testing"

// The queue a connection makes in front of a slow line does not widen its window.
func TestH_LowestRoundTrip(t *testing.T) {
	info := &RoundTripInfo{minRtt: 50}
	if info.hLowest() != 0 {
		t.Fatal("a round trip before the first")
	}
	for i, rtt := range []uint32{120, 110, 400, 900, 3000, 3000} {
		info.Update(rtt, uint32(i*100))
	}
	if info.hLowest() != 110 || info.SmoothedTime() < 500 {
		t.Fatal("lowest ", info.hLowest(), ", average ", info.SmoothedTime())
	}
}
