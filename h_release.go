package box

import (
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
)

// hRelease lets a closed box go of its proxies and its options. The box itself can stay in memory for
// long after it was closed: a timer that is still to come, or that was stopped but not yet dropped by
// Go, or a connection of a library that ends later, refers to it through the context. Each is small,
// but with 1,500 proxies the box behind it is 6 MB, and the next one started beside it: iOS ended the
// VPN on a switch of the profile.
//
// A hot reload that still runs is not waited for: it does this itself when it is over (hReloaded).
func (s *Box) hRelease() {
	s.released.Store(true)
	if !s.reloadAccess.TryLock() {
		return
	}
	defer s.reloadAccess.Unlock()
	s.outbound.HRelease()
	s.endpoint.HRelease()
	s.dnsTransport.HRelease()
	if monitor := monitoring.Get(s.ctx); monitor != nil {
		monitor.HRelease()
	}
	if history := service.PtrFromContext[urltest.HistoryStorage](s.ctx); history != nil {
		history.HRelease()
	}
	s.runningOptions = option.Options{}
}

// hReloaded ends a hot reload.
func (s *Box) hReloaded() {
	s.reloadAccess.Unlock()
	if s.released.Load() {
		s.hRelease()
	}
}
