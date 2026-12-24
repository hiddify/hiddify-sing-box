package route

import (
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing/common/observable"
	"github.com/stretchr/testify/require"
)

// TestH_ReferencesPacedForTestResults: a burst of test results costs few updates, the last result
// is still followed by one, and a pause or a change of the mode does not wait.
func TestH_ReferencesPacedForTestResults(t *testing.T) {
	const interval = 200 * time.Millisecond
	changes, results := observable.NewSubscriber[struct{}](1), observable.NewSubscriber[struct{}](1)
	changed, done := changes.Subscription()
	tested, _ := results.Subscription()
	var updates atomic.Int32
	ended := make(chan struct{})
	go func() {
		hReferenceLoop(changed, tested, done, interval, func() { updates.Add(1) })
		close(ended)
	}()

	results.Emit(struct{}{})
	require.Eventually(t, func() bool { return updates.Load() == 1 }, interval/2, time.Millisecond, "the first result does not wait")
	for range 50 {
		results.Emit(struct{}{})
		time.Sleep(time.Millisecond)
	}
	require.EqualValues(t, 1, updates.Load(), "each result had an update")
	changes.Emit(struct{}{})
	require.Eventually(t, func() bool { return updates.Load() == 2 }, interval/2, time.Millisecond, "a change waited")
	require.Eventually(t, func() bool { return updates.Load() == 3 }, 3*interval, time.Millisecond, "the last results had no update")
	time.Sleep(2 * interval)
	require.EqualValues(t, 3, updates.Load(), "an update for nothing")
	changes.Close()
	select {
	case <-ended:
	case <-time.After(time.Second):
		t.Fatal("the loop did not end")
	}
}
