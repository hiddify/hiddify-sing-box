package endpoint

import "github.com/sagernet/sing-box/adapter"

var _ adapter.ServerAddresser = (*Manager)(nil)

// ServerAddress is the server address of the endpoint tagged tag (option.ServerAddress). //H
func (m *Manager) ServerAddress(tag string) string {
	m.access.Lock()
	defer m.access.Unlock()
	return m.servers[tag]
}
