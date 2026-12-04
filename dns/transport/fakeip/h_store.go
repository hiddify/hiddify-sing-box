package fakeip

import "github.com/sagernet/sing-box/adapter"

// start is the address allocation begins after, as Start sets it for a new store.
func (p *addressPool) start() {
	if p.addressRange.IsValid() {
		p.current = p.addressRange.Addr().Next()
	}
	p.resetReservation()
}

// restartAllocation makes the next addresses the first of the ranges again, and saves that, so
// a flushed store hands out the same addresses as a new one, also after a restart from the
// cache file. The caller holds addressAccess and has emptied the storage: no address is in use.
// From reF1nd/sing-box 08fc1d8a.
func (s *Store) restartAllocation() error {
	s.inet4.start()
	s.inet6.start()
	return s.storage.FakeIPSaveMetadata(&adapter.FakeIPMetadata{
		Inet4Range:   s.inet4.addressRange,
		Inet6Range:   s.inet6.addressRange,
		Inet4Current: s.inet4.current,
		Inet6Current: s.inet6.current,
	})
}
