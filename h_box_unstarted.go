package box

import "github.com/sagernet/sing-box/adapter/outbound"

// hCloseUnstarted closes the outbounds and endpoints that the box created and never started, which its
// scope knows nothing of: all of them in a box that only checks a config (see adapter.Unstarted).
func (s *Box) hCloseUnstarted() {
	err := s.outbound.HCloseUnstarted()
	if err != nil {
		s.logger.Debug("close what was not started: ", err)
	}
}

// hCloseUncreated does the same for a box that could not be created.
func hCloseUncreated(created bool, outbounds *outbound.Manager) {
	if !created {
		_ = outbounds.HCloseUnstarted()
	}
}
