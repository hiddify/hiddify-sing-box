package warp

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

// a network change while the device sleeps is checked after the wake, once
func TestH_NetworkChangeWhilePausedIsCheckedAfterWake(t *testing.T) {
	f := &warpFailover{}
	require.False(t, f.takeNetworkCheck(true, true), "no check runs while paused")
	require.False(t, f.takeNetworkCheck(true, false), "a later paused tick keeps the change")
	require.True(t, f.takeNetworkCheck(false, false), "the first check after the wake checks the change")
	require.False(t, f.takeNetworkCheck(false, false), "only once")
	require.True(t, f.takeNetworkCheck(false, true), "a change while awake is checked at once")
	require.False(t, f.takeNetworkCheck(false, false))
}

// a network change whose check found another check running is checked by the next one
func TestH_NetworkChangeMissedByBusyCheck(t *testing.T) {
	w := &WARPEndpoint{ctx: context.Background()}
	f := &warpFailover{}
	session := &warpSession{failover: f}
	f.access.Lock() // another check is running
	w.check(session, true)
	f.access.Unlock()
	require.True(t, f.takeNetworkCheck(false, false), "the next check checks the missed change")
	require.False(t, f.takeNetworkCheck(false, false), "only once")
}

func TestH_WakeSignal(t *testing.T) {
	manager := service.FromContext[pause.Manager](pause.WithDefaultManager(context.Background()))
	woken, stop := wakeSignal(manager)
	manager.DevicePause()
	select {
	case <-woken:
		t.Fatal("a pause is not a wake")
	default:
	}
	manager.DeviceWake()
	select {
	case <-woken:
	case <-time.After(time.Second):
		t.Fatal("no signal on device wake")
	}
	manager.NetworkPause()
	manager.NetworkWake()
	select {
	case <-woken:
	case <-time.After(time.Second):
		t.Fatal("no signal on network wake")
	}
	stop()
	manager.DevicePause()
	manager.DeviceWake()
	select {
	case <-woken:
		t.Fatal("signal after stop")
	default:
	}

	none, stopNone := wakeSignal(nil)
	require.Nil(t, none)
	stopNone()
}
