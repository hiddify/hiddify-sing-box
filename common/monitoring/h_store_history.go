package monitoring

import "github.com/sagernet/sing-box/adapter"

// storeHistory hands the storage a copy of an outbound's result: the state stays the
// monitoring's own, guarded by its lock (see urltest.HistoryStorage.ReplaceURLTestHistory).
func (m *OutboundMonitoring) storeHistory(tag string, history adapter.URLTestHistory) {
	if replacer, isReplacer := m.history.(interface {
		ReplaceURLTestHistory(tag string, history adapter.URLTestHistory)
	}); isReplacer {
		replacer.ReplaceURLTestHistory(tag, history)
		return
	}
	m.history.StoreURLTestHistory(tag, &history)
}
