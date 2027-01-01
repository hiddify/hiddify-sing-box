package monitoring

import "github.com/sagernet/sing-box/adapter"

// ReadHistory is what OutboundsHistory("") tells of one outbound, written into history: for a list of
// thousands, whose copies all at once are more than a VPN on iOS has left. False: nothing is known of it.
func (m *OutboundMonitoring) ReadHistory(outboundTag string, history *adapter.URLTestHistory) bool {
	registry := m.reg()
	if registry == nil { // before Start
		return false
	}
	state, known := registry.outbounds[outboundTag]
	if !known {
		return false
	}
	if !m.readUrlTest(outboundTag, history) {
		return false
	}
	state.mu.Lock()
	history.Tentative = history.Tentative || state.tentative // as confirmed does for the app
	state.mu.Unlock()
	return true
}

// readUrlTest is getUrlTest into history.
func (m *OutboundMonitoring) readUrlTest(outboundTag string, history *adapter.URLTestHistory) bool {
	registry := m.reg()
	state, known := registry.outbounds[outboundTag]
	if !known {
		return false
	}
	if _, isGroup := registry.groups[outboundTag]; isGroup {
		last := m.getUrlTest(outboundTag)
		if last != nil {
			*history = *last
		}
		return last != nil
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	*history = state.history
	history.IsFromCache = state.from_cache
	return true
}
