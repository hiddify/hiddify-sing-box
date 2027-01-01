package route

import (
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/observable"

	"github.com/stretchr/testify/require"
)

type hOnDemandEndpoint struct {
	adapter.OnDemandEndpoint
	access    sync.Mutex
	connected bool
}

func (e *hOnDemandEndpoint) SetKeepIdleConnections(keep bool) {
	e.access.Lock()
	defer e.access.Unlock()
	e.connected = keep
}

func (e *hOnDemandEndpoint) isConnected() bool {
	e.access.Lock()
	defer e.access.Unlock()
	return e.connected
}

// A test of an endpoint with on_demand that is not selected connects it, whatever the routing finds meanwhile,
// and the endpoint is suspended again after it.
func TestH_HoldOnDemand(t *testing.T) {
	t.Parallel()
	manager := &ReferenceManager{logger: log.NewNOPFactory().Logger(), subscriber: observable.NewSubscriber[struct{}](1)}
	defer manager.subscriber.Close()
	updates, _ := manager.subscriber.Subscription()
	endpoint := &hOnDemandEndpoint{}
	update := func(referenced, devicePaused bool) {
		keepIdle := make(map[any]bool)
		manager.applyOnDemand(keepIdle, endpoint, idleTarget{value: endpoint, keeper: endpoint, keep: referenced && !devicePaused, devicePaused: devicePaused})
		manager.hHolds.forget([]adapter.OnDemandEndpoint{endpoint})
		manager.keepIdle = keepIdle
	}
	update(false, false)
	require.False(t, endpoint.isConnected())

	// with and without an update between the hold and its release
	for _, between := range []bool{true, false} {
		release := manager.HoldOnDemand(endpoint)
		second := manager.HoldOnDemand(endpoint)
		require.True(t, endpoint.isConnected())
		if between {
			update(false, false)
			require.True(t, endpoint.isConnected(), "an update suspended it under a test")
		}
		release()
		release()
		if between {
			update(false, false)
			require.True(t, endpoint.isConnected(), "the other test still runs")
		}
		second()
		select {
		case <-updates:
		case <-time.After(5 * time.Second):
			t.Fatal("no update after the last release")
		}
		update(false, false)
		require.False(t, endpoint.isConnected(), "it stays connected after the test")
	}

	// the device sleeps: no test holds it awake
	release := manager.HoldOnDemand(endpoint)
	update(false, true)
	require.False(t, endpoint.isConnected())
	release()

	// selected during a test, it stays
	update(false, false)
	release = manager.HoldOnDemand(endpoint)
	update(true, false)
	release()
	update(true, false)
	require.True(t, endpoint.isConnected())
}
