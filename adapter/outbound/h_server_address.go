package outbound

import "github.com/sagernet/sing-box/adapter"

var _ adapter.ServerAddresser = (*Manager)(nil)

// ServerAddress is the server address of the outbound, or else the endpoint, tagged tag. //H
func (m *Manager) ServerAddress(tag string) string {
	m.access.RLock()
	_, found := m.outboundByTag[tag]
	address := m.servers[tag]
	m.access.RUnlock()
	if found {
		return address
	}
	if addresser, ok := m.endpoint.(adapter.ServerAddresser); ok {
		return addresser.ServerAddress(tag)
	}
	return ""
}
