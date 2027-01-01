package outbound

import "github.com/sagernet/sing-box/adapter"

var _ adapter.InsecureReasoner = (*Manager)(nil)

// InsecureReason is why the outbound or endpoint tagged tag is not secure. //H
func (m *Manager) InsecureReason(tag string) string {
	m.access.RLock()
	defer m.access.RUnlock()
	return m.insecure[tag]
}
