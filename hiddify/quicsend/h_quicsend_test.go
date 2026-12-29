package quicsend

import (
	"testing"
	"time"

	"github.com/hiddify/dynbuf"
	"github.com/sagernet/sing/common/memory"

	"github.com/stretchr/testify/require"
)

// hMemory is a device with so much memory left, less what the pool holds.
func hMemory(t *testing.T, left int64) {
	dynbuf.Shared.SetSource(func() (uint64, bool) { return uint64(max(0, left-dynbuf.Shared.Used())), true })
	t.Cleanup(func() {
		dynbuf.Shared.SetSource(func() (uint64, bool) { return memory.Available(), memory.AvailableAvailable() })
	})
	dynbuf.Shared.Check()
}

// hLine carries so many bytes a second, and answers after rtt when nothing waits in front of it.
type hLine struct {
	speed float64
	rtt   time.Duration
}

// hUpload sends as much as the window allows for so many round trips, and returns the largest one.
func hUpload(w *Window, line hLine, rounds int) (largest int64) {
	var before int64
	for range rounds {
		taken := int64(0)
		for w.Allows(taken) {
			taken += 1700
		}
		largest = max(largest, taken)
		if before == 0 {
			before = taken
		}
		// what is acknowledged now went out in the round trip before
		w.Round(taken, true, before, max(line.rtt, time.Duration(float64(before)/line.speed*float64(time.Second))))
		before = taken
	}
	return
}

var (
	hSlowLine = hLine{5e6 / 8, 160 * time.Millisecond}
	hFastLine = hLine{500e6 / 8, 100 * time.Millisecond}
)

// The window is as large as the line has use for: the memory of an iPhone goes to a fast one, and a slow one, where
// more would only wait or be lost, leaves it to others.
func TestH_WindowFollowsTheLine(t *testing.T) {
	hMemory(t, 100<<20)
	fast := New()
	defer fast.Close()
	require.GreaterOrEqual(t, hUpload(fast, hFastLine, 20), int64(most))

	slow := New()
	defer slow.Close()
	require.LessOrEqual(t, hUpload(slow, hSlowLine, 100), int64(2*free+1700), "it tries a larger one now and then")
	require.EqualValues(t, free, slow.size.Limit(), "and goes back")

	require.Greater(t, hUpload(slow, hFastLine, pause), int64(4<<20), "a line that gets faster is noticed at once")
}

// What a connection holds counts for all protocols, and comes back when it rests or ends.
func TestH_WindowSharesTheMemory(t *testing.T) {
	hMemory(t, 100<<20)
	before := dynbuf.Shared.Used()
	w := New()
	require.True(t, w.Allows(free-1))
	require.Equal(t, before, dynbuf.Shared.Used(), "a little is free")
	hUpload(w, hFastLine, 20)
	require.Greater(t, dynbuf.Shared.Used(), before+4<<20)

	limit := w.size.Limit()
	w.Rest()
	require.False(t, w.Allows(most*2))
	require.Equal(t, limit, w.size.Limit(), "a moment without anything on its way changes nothing")
	w.Rest()
	require.Eventually(t, func() bool { return dynbuf.Shared.Used() == before }, dynbuf.RestAfter+time.Second, 10*time.Millisecond)

	hUpload(w, hFastLine, 20)
	require.Greater(t, dynbuf.Shared.Used(), before+4<<20)
	w.Close()
	require.Equal(t, before, dynbuf.Shared.Used())
}

// Without memory the window goes back to what is always allowed, and grows again when there is some.
func TestH_WindowSurvivesAShortage(t *testing.T) {
	hMemory(t, 100<<20)
	w := New()
	defer w.Close()
	hUpload(w, hFastLine, 20)
	hMemory(t, 1<<20)
	require.True(t, w.Allows(free-1), "a connection with nothing on its way hears nothing")
	require.LessOrEqual(t, hUpload(w, hFastLine, 20), int64(free+1700))
	hMemory(t, 100<<20)
	require.Eventually(t, func() bool { return hUpload(w, hFastLine, 1) >= most }, 5*time.Second, 20*time.Millisecond,
		"it stayed small for good")
}
