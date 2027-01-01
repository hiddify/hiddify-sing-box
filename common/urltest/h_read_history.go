package urltest

import "github.com/sagernet/sing-box/adapter"

// ReadURLTestHistory is LoadURLTestHistory into history, without a copy of its own for each: a group of
// thousands is looked through at every list of the proxies. False: there is none, and history is as it was.
func (s *HistoryStorage) ReadURLTestHistory(tag string, history *adapter.URLTestHistory) bool {
	if s == nil {
		return false
	}
	s.access.RLock()
	defer s.access.RUnlock()
	stored := s.delayHistory[tag]
	if stored == nil {
		return false
	}
	*history = *stored
	return true
}
