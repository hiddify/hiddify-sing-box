package outbound

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/sunset"
)

var _ adapter.SunsetReporter = (*Manager)(nil)

// SunsetWarnings returns the changes whose old way the outbound tagged tag takes now and whose
// warning has started at now. //H
func (m *Manager) SunsetWarnings(tag string, now time.Time) []*sunset.Change {
	m.access.RLock()
	subject := m.sunsets[tag]
	m.access.RUnlock()
	return subject.Warnings(now)
}
