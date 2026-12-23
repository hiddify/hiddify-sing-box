package awg

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func hShortReadiness(t *testing.T) {
	wait, late := readyWait, lateWait
	readyWait, lateWait = 200*time.Millisecond, 400*time.Millisecond
	t.Cleanup(func() { readyWait, lateWait = wait, late })
}

// Ready with the first handshake, not after a fixed time, and tested once.
func TestH_ReadyWithTheFirstHandshake(t *testing.T) {
	hShortReadiness(t)
	ep := hTestEndpoint(nil)
	var tests int
	started := time.Now()
	ep.followReadiness(context.Background(), hHandshakeAt(started.Add(30*time.Millisecond)), func() {
		require.True(t, adapter.IsReady(ep), "tested before it is ready: the test would wait")
		tests++
	})
	require.Less(t, time.Since(started), readyWait)
	require.Equal(t, 1, tests)
}

// Without a handshake it is tested when readyWait is over, to fail, and again when one comes.
func TestH_ReadyLateHandshakeIsTestedAgain(t *testing.T) {
	hShortReadiness(t)
	ep := hTestEndpoint(nil)
	started := time.Now()
	var tests []time.Duration
	ep.followReadiness(context.Background(), hHandshakeAt(started.Add(300*time.Millisecond)), func() {
		tests = append(tests, time.Since(started))
	})
	require.Len(t, tests, 2)
	require.GreaterOrEqual(t, tests[0], readyWait)
	require.GreaterOrEqual(t, tests[1], 300*time.Millisecond)

	dead := hTestEndpoint(nil)
	count := 0
	dead.followReadiness(context.Background(), hHandshakeAt(time.Now().Add(time.Hour)), func() { count++ })
	require.Equal(t, 1, count)
	require.True(t, adapter.IsReady(dead))
}

// A closed endpoint asks for no test: of a lazy one, it created the endpoint again, which asked for
// the next.
func TestH_ReadyStopsWithTheEndpoint(t *testing.T) {
	hShortReadiness(t)
	ep := hTestEndpoint(nil)
	ctx, cancel := context.WithCancel(context.Background())
	var tests atomic.Int32
	time.AfterFunc(50*time.Millisecond, cancel)
	ep.followReadiness(ctx, hHandshakeAt(time.Now().Add(time.Hour)), func() { tests.Add(1) })
	require.Zero(t, tests.Load())
	require.False(t, adapter.IsReady(ep))
}

// A server waits for its peers: there is no handshake to wait for.
func TestH_ReadyServerAtOnce(t *testing.T) {
	require.False(t, hasPeerAddress([]option.AwgPeerOptions{{PublicKey: "a"}, {Address: "192.0.2.1"}}))
	require.True(t, hasPeerAddress([]option.AwgPeerOptions{{PublicKey: "a"}, {Address: "vpn.example", Port: 1}}))
	ep := hTestEndpoint(nil)
	require.NoError(t, htest.Start(ep, adapter.StartStatePostStart))
	require.True(t, adapter.IsReady(ep))
}

// hHandshakeAt is a device whose handshake is through at.
func hHandshakeAt(at time.Time) func(context.Context, time.Duration) bool {
	return func(ctx context.Context, wait time.Duration) bool {
		connected := time.Until(at) < wait
		if connected {
			wait = time.Until(at)
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(wait):
			return connected
		}
	}
}
