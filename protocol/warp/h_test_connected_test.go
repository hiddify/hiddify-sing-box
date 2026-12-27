package warp

import (
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type hStatusOutbound struct {
	adapter.Outbound
	ready atomic.Bool
}

func (o *hStatusOutbound) Close() error { return nil }

func (o *hStatusOutbound) Status() adapter.Status {
	if o.ready.Load() {
		return adapter.StatusReady
	}
	return adapter.StatusConnecting
}

// A tunnel that connects after its test failed is tested when it connects, once, not at the next
// regular test.
func TestH_WARPTestedWhenConnected(t *testing.T) {
	poll := connectedPoll
	connectedPoll = 10 * time.Millisecond
	t.Cleanup(func() { connectedPoll = poll })

	start := func() (*WARPEndpoint, *hStatusOutbound, *atomic.Int32) {
		ep := hNewWARP(t, hTestContext(t), option.WARPEndpointOptions{Mode: modeMASQUE})
		inner, tests := &hStatusOutbound{}, &atomic.Int32{}
		ep.startHandler = func() {
			ep.mtx.Lock()
			ep.endpoint = inner
			ep.mtx.Unlock()
		}
		ep.testNow = func() {
			assert.True(t, adapter.IsReady(ep), "tested before it is ready: the test would wait")
			tests.Add(1)
		}
		require.NoError(t, htest.Start(ep, adapter.StartStatePostStart))
		return ep, inner, tests
	}

	_, inner, tests := start()
	time.Sleep(50 * time.Millisecond)
	require.Zero(t, tests.Load(), "still connecting")
	inner.ready.Store(true)
	require.Eventually(t, func() bool { return tests.Load() == 1 }, time.Second, 5*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	require.EqualValues(t, 1, tests.Load())

	closed, inner, tests := start()
	require.NoError(t, closed.Close())
	time.Sleep(30 * time.Millisecond)
	inner.ready.Store(true)
	time.Sleep(50 * time.Millisecond)
	require.Zero(t, tests.Load(), "a closed endpoint asks for no test")

	// an endpoint that failed for good never connects: it is not followed any longer
	failed := hNewWARP(t, hTestContext(t), option.WARPEndpointOptions{Mode: modeMASQUE})
	failed.testNow = func() { assert.Fail(t, "a failed endpoint asks for no test") }
	failed.fail(errors.New("cannot work as configured"))
	ended := make(chan struct{})
	go func() {
		failed.testWhenConnected()
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(time.Second):
		require.Fail(t, "still following a failed endpoint")
	}
}

// A tunnel that was lost and connects again, or that another one replaced, has what failed meanwhile
// tested again (hiddify-app#3089).
func TestH_WARPTestedWhenConnectedAgain(t *testing.T) {
	poll, ready := connectedPoll, readyPoll
	connectedPoll, readyPoll = 10*time.Millisecond, 10*time.Millisecond
	t.Cleanup(func() { connectedPoll, readyPoll = poll, ready })

	ep := hNewWARP(t, hTestContext(t), option.WARPEndpointOptions{Mode: modeMASQUE})
	use := func(inner adapter.Outbound) {
		ep.mtx.Lock()
		ep.endpoint = inner
		ep.mtx.Unlock()
	}
	inner := &hStatusOutbound{}
	inner.ready.Store(true)
	var first atomic.Int32
	again := make(chan time.Time, 10)
	ep.startHandler = func() { use(inner) }
	ep.testNow = func() { first.Add(1) }
	ep.testAgain = func(since time.Time) { again <- since }
	require.NoError(t, htest.Start(ep, adapter.StartStatePostStart))
	require.Eventually(t, func() bool { return first.Load() == 1 }, time.Second, 5*time.Millisecond)
	time.Sleep(50 * time.Millisecond)
	require.Empty(t, again, "it stayed connected")

	next := func(what string) time.Time {
		t.Helper()
		select {
		case since := <-again:
			return since
		case <-time.After(time.Second):
			require.Fail(t, what)
			return time.Time{}
		}
	}
	lost := time.Now()
	inner.ready.Store(false)
	time.Sleep(50 * time.Millisecond)
	require.Empty(t, again, "not connected yet")
	inner.ready.Store(true)
	require.WithinDuration(t, lost, next("connected again"), 40*time.Millisecond)

	replacement := &hStatusOutbound{}
	replacement.ready.Store(true)
	use(replacement) // ready at once: never seen as lost
	next("replaced")
	time.Sleep(50 * time.Millisecond)
	require.Empty(t, again)
	require.EqualValues(t, 1, first.Load())
}

func TestH_WARPLostSince(t *testing.T) {
	now := time.Now()
	require.Equal(t, now.Add(-staleHandshake), lostSince(now.Add(-time.Hour), now), "it may have been dead since its last handshake")
	require.Equal(t, now, lostSince(now.Add(-time.Minute), now), "one that comes and goes")
}
