package box

import (
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	E "github.com/sagernet/sing/common/exceptions"
)

// hCloseUnstarted closes the outbounds and endpoints that the box created and never started, which its
// scope knows nothing of: all of them in a box that only checks a config (see adapter.Unstarted).
func (s *Box) hCloseUnstarted() {
	err := E.Errors(s.outbound.HCloseUnstarted(), s.endpoint.HCloseUnstarted())
	if err != nil {
		s.logger.Debug("close what was not started: ", err)
	}
}

// hCloseUncreated does the same for a box that could not be created.
func hCloseUncreated(created bool, outbounds *outbound.Manager, endpoints *endpoint.Manager) {
	if !created {
		_ = E.Errors(outbounds.HCloseUnstarted(), endpoints.HCloseUnstarted())
	}
}
