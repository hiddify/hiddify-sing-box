package urltest

import "github.com/sagernet/sing-box/adapter"

// ReplaceURLTestHistory makes a copy of history tag's entry, every field of it. The monitoring
// stores its results this way. It stored a pointer to its own state, which the storage then
// shared: the storage and the groups wrote it in place without the monitoring's lock, and it
// kept a removed outbound's state alive, and after a hot reload the IP info it showed stayed
// that of the state from before the reload.
func (s *HistoryStorage) ReplaceURLTestHistory(tag string, history adapter.URLTestHistory) {
	s.access.Lock()
	s.delayHistory[tag] = &history
	s.access.Unlock()
	s.notifyUpdated()
}
