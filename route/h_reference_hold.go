package route

import (
	"slices"
	"sync"

	"github.com/sagernet/sing-box/adapter"
)

var _ adapter.OnDemandHolder = (*ReferenceManager)(nil)

// onDemandHolds are the endpoints with on_demand that something uses without the routing (adapter.HoldOnDemand).
// access is also held while the manager connects or suspends one: otherwise an update that began before a hold
// could suspend the endpoint under it.
type onDemandHolds struct {
	access sync.Mutex
	held   map[adapter.OnDemandEndpoint]int
	resume map[adapter.OnDemandEndpoint]bool // connected by a hold, which the last update does not know
}

func (m *ReferenceManager) HoldOnDemand(endpoint adapter.OnDemandEndpoint) func() {
	m.hHolds.access.Lock()
	defer m.hHolds.access.Unlock()
	if m.hHolds.held == nil {
		m.hHolds.held = make(map[adapter.OnDemandEndpoint]int)
		m.hHolds.resume = make(map[adapter.OnDemandEndpoint]bool)
	}
	m.hHolds.held[endpoint]++
	if m.hHolds.held[endpoint] == 1 && (m.pauseManager == nil || !m.pauseManager.IsDevicePaused()) {
		m.hHolds.resume[endpoint] = true
		endpoint.SetKeepIdleConnections(true)
	}
	return sync.OnceFunc(func() {
		m.hHolds.access.Lock()
		m.hHolds.held[endpoint]--
		last := m.hHolds.held[endpoint] == 0
		if last {
			delete(m.hHolds.held, endpoint)
		}
		m.hHolds.access.Unlock()
		if last {
			m.subscriber.Emit(struct{}{}) // suspends it, unless the routing uses it
		}
	})
}

// applyOnDemand is applyKeepIdle for an endpoint with on_demand.
func (m *ReferenceManager) applyOnDemand(keepIdle map[any]bool, endpoint adapter.OnDemandEndpoint, target idleTarget) {
	m.hHolds.access.Lock()
	defer m.hHolds.access.Unlock()
	// a login that waits for the user ends with a suspension: the test that started it is over long before
	if !target.devicePaused && (m.hHolds.held[endpoint] > 0 || adapter.PendingAuthChallenge(endpoint) != nil) {
		target.keep = true
	}
	if m.hHolds.resume[endpoint] {
		delete(m.hHolds.resume, endpoint)
		if m.keepIdle != nil {
			m.keepIdle[endpoint] = true
		}
	}
	m.applyKeepIdle(keepIdle, target)
}

// forget lets go of the endpoints that are not in the box any more, after a hot reload.
func (h *onDemandHolds) forget(running []adapter.OnDemandEndpoint) {
	h.access.Lock()
	defer h.access.Unlock()
	for endpoint := range h.resume {
		if h.held[endpoint] == 0 && !slices.Contains(running, endpoint) {
			delete(h.resume, endpoint)
		}
	}
}
