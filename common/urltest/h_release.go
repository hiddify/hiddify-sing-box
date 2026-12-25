package urltest

import "github.com/sagernet/sing-box/adapter"

// HRelease lets the storage of a closed box go of its results (box.hRelease).
func (s *HistoryStorage) HRelease() {
	s.access.Lock()
	defer s.access.Unlock()
	s.delayHistory = make(map[string]*adapter.URLTestHistory)
	s.updateHooks = nil
}
