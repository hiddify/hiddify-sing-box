package endpoint

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

// hLookupEndpoint looks up another endpoint while it starts, as a WireGuard endpoint
// does when it resolves a detour that is an endpoint (e.g. WARP).
type hLookupEndpoint struct {
	adapter.Endpoint
	tag     string
	manager *Manager
	lookup  string
	found   bool
}

func (e *hLookupEndpoint) Type() string { return "test" }
func (e *hLookupEndpoint) Tag() string  { return e.tag }

func (e *hLookupEndpoint) Start(stage adapter.StartStage, _ *adapter.Scope) error {
	if stage == adapter.StartStatePostStart && e.lookup != "" {
		_, e.found = e.manager.Get(e.lookup)
	}
	return nil
}

func TestH_StartLetsEndpointsLookUpOthers(t *testing.T) {
	t.Parallel()
	manager := NewManager(nil)
	detour := &hLookupEndpoint{tag: "warp", manager: manager}
	wireguard := &hLookupEndpoint{tag: "wg", manager: manager, lookup: "warp"}
	for _, endpoint := range []*hLookupEndpoint{detour, wireguard} {
		manager.endpoints = append(manager.endpoints, endpoint)
		manager.endpointByTag[endpoint.tag] = endpoint
	}
	scope := adapter.NewScope(t.Context(), log.NewNOPFactory().Logger())
	done := make(chan error, 1)
	go func() {
		for _, stage := range []adapter.StartStage{adapter.StartStateInitialize, adapter.StartStateStart, adapter.StartStatePostStart, adapter.StartStateStarted} {
			if err := manager.Start(stage, scope); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("endpoint manager start deadlocked")
	}
	require.True(t, wireguard.found)
	require.True(t, manager.started)
}
