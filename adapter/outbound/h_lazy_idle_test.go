package outbound

import (
	"context"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

// The phone goes to sleep while a proxy waits out its linger: it is closed at once, or the keepalives of
// its server wake the phone until the linger is over (hiddify-app#3198).
func TestH_LazyClosesAtSleep(t *testing.T) {
	setLazyTimes(t, time.Hour, time.Minute)
	lazy, world, _ := newTestLazy(t)
	lazy.CloseIdleConnections()
	require.EqualValues(t, 0, world.created.Load(), "nothing is created for it")

	conn, err := lazy.DialContext(context.Background(), N.NetworkTCP, M.Socksaddr{})
	require.NoError(t, err)
	lazy.CloseIdleConnections()
	require.True(t, lazy.Loaded(), "never closed under a connection")
	require.EqualValues(t, 1, world.idle.Load(), "the real outbound closes what is idle in it")

	require.NoError(t, conn.Close())
	require.True(t, lazy.Loaded(), "it lingers")
	lazy.CloseIdleConnections()
	require.False(t, lazy.Loaded())
	require.EqualValues(t, 1, world.closed.Load())

	conn, err = lazy.DialContext(context.Background(), N.NetworkTCP, M.Socksaddr{})
	require.NoError(t, err, "created again when needed again")
	require.NoError(t, conn.Close())
	require.True(t, lazy.Loaded(), "the sleep changes nothing for the next linger")
}

// A URL test holds the outbound without a connection: the sleep does not close it under the test.
func TestH_LazyInATestStaysAtSleep(t *testing.T) {
	setLazyTimes(t, time.Hour, time.Minute)
	lazy, world, _ := newTestLazy(t)
	release := lazy.Acquire()
	conn, err := lazy.DialContext(context.Background(), N.NetworkTCP, M.Socksaddr{})
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	lazy.CloseIdleConnections()
	require.True(t, lazy.Loaded())
	release()
	require.Eventually(t, func() bool { return world.closed.Load() == 1 }, 2*time.Second, 5*time.Millisecond)
}

// What was open as the phone fell asleep, and what a background app opens meanwhile, does not linger when it ends.
func TestH_LazyDoesNotLingerAsleep(t *testing.T) {
	setLazyTimes(t, time.Hour, time.Minute)
	lazy, world, _ := newTestLazy(t)
	lazy.ctx = pause.WithDefaultManager(lazy.ctx)
	manager := service.FromContext[pause.Manager](lazy.ctx)
	conn, err := lazy.DialContext(context.Background(), N.NetworkTCP, M.Socksaddr{})
	require.NoError(t, err)
	lazy.CloseIdleConnections()
	manager.DevicePause()
	for closed := int64(1); closed <= 2; closed++ {
		require.NoError(t, conn.Close())
		require.Eventually(t, func() bool { return int64(world.closed.Load()) == closed }, 2*time.Second, 5*time.Millisecond)
		conn, err = lazy.DialContext(context.Background(), N.NetworkTCP, M.Socksaddr{})
		require.NoError(t, err)
	}
	manager.DeviceWake()
	require.NoError(t, conn.Close())
	require.True(t, lazy.Loaded(), "awake it lingers")
}
