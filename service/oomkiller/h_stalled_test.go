package oomkiller

import (
	"context"
	"runtime/debug"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"

	"github.com/stretchr/testify/require"
)

type hNetwork struct {
	adapter.NetworkManager
	resets int
}

func (n *hNetwork) ReleaseMemory(context.Context) { n.resets++ }

// hConnections holds the memory of its stalled connections.
type hConnections struct {
	adapter.ConnectionManager
	watched bool
	held    [][]byte
	calls   int
}

func (c *hConnections) Count() int               { return len(c.held) }
func (c *hConnections) WatchStalledConnections() { c.watched = true }
func (c *hConnections) CloseStalledConnections(time.Duration) int {
	c.calls++
	n := (len(c.held) + 1) / 2
	c.held = append([][]byte(nil), c.held[n:]...)
	return n
}

func hHold(count, size int) (out [][]byte) {
	for range count {
		b := make([]byte, size)
		for i := 0; i < size; i += 4096 {
			b[i] = 1
		}
		out = append(out, b)
	}
	return
}

func hPoll(t *testing.T, lowMemory bool, stalled, other int) (*hNetwork, *hConnections, *adaptiveTimer) {
	previous := common.LowMemory
	common.SetLowMemory(lowMemory)
	CountGoMemoryOnly()
	t.Cleanup(func() { common.SetLowMemory(previous); goUsageOnly.Store(false) })
	debug.FreeOSMemory()
	base := MemoryUsage()
	rest := hHold(other, 8<<20)
	connections := &hConnections{held: hHold(stalled, 8<<20)}
	network := &hNetwork{}
	// the threshold is 5 MB below: 13 MB from what is left of 8 when half are closed, as the usage of Go is not steady
	config, err := buildTimerConfig(option.OOMKillerServiceOptions{}, base+50<<20, policyModeMemoryLimit, false)
	require.NoError(t, err)
	timer := newAdaptiveTimer(log.NewNOPFactory().NewLogger("oom"), network, connections, nil, nil, new(atomic.Uint32), config)
	timer.timer = time.AfterFunc(time.Hour, func() {})
	timer.poll()
	require.NotNil(t, append(rest, nil))
	return network, connections, timer
}

// Closing the stalled connections stands in for the reset of all when it frees enough.
func TestH_StalledClosedBeforeReset(t *testing.T) {
	network, connections, timer := hPoll(t, true, 8, 0)
	require.True(t, connections.watched)
	require.Equal(t, 1, connections.calls, "half of them was enough")
	require.Zero(t, network.resets)
	require.False(t, timer.hasReset)
}

// Memory that others hold still ends in a reset, after every stalled connection was closed.
func TestH_ResetWhenStalledAreNotEnough(t *testing.T) {
	network, connections, _ := hPoll(t, true, 2, 8)
	require.Empty(t, connections.held)
	require.Equal(t, 1, network.resets)
}

// Outside low-memory mode nothing changes.
func TestH_StalledOnlyInLowMemory(t *testing.T) {
	network, connections, _ := hPoll(t, false, 8, 0)
	require.False(t, connections.watched)
	require.Zero(t, connections.calls)
	require.Equal(t, 1, network.resets)
}
