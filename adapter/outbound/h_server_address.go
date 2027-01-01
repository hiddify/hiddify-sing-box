package outbound

import "github.com/sagernet/sing-box/adapter"

var _ adapter.ServerAddresser = (*Manager)(nil)

// ServerAddress is the server address of the outbound or endpoint tagged tag. //H
func (m *Manager) ServerAddress(tag string) string {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.servers[tag]
}
