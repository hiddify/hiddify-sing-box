package endpoint

import "github.com/sagernet/sing-box/adapter"

// HRelease lets the manager of a closed box go of its endpoints (box.hRelease).
func (m *Manager) HRelease() {
	m.access.Lock()
	defer m.access.Unlock()
	m.endpoints = nil
	m.endpointByTag = make(map[string]adapter.Endpoint)
	m.insecure = make(map[string]string)
	m.servers = make(map[string]string)
}

// HCloseUnstarted closes what was created and never started (adapter.Unstarted).
func (m *Manager) HCloseUnstarted() error {
	return m.unstarted.Close()
}
