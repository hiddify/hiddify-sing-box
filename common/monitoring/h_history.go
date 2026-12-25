package monitoring

import "github.com/sagernet/sing-box/adapter"

// OutboundHistory is what OutboundsHistory("") says of one outbound, without a copy of all of them.
func (m *OutboundMonitoring) OutboundHistory(tag string) *adapter.URLTestHistory {
	if m.reg() == nil { // before Start
		return nil
	}
	return m.confirmed("", tag, m.getUrlTest(tag))
}
