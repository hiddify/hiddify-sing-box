package daemon

import "github.com/sagernet/sing-box/common/trafficcontrol"

// hTrafficManager returns the traffic manager of the running core, nil without one. The totals of a
// status start from zero with it, so a speed is the difference of two totals of the same core only.
func (s *StartedService) hTrafficManager() *trafficcontrol.Manager {
	s.serviceAccess.RLock()
	defer s.serviceAccess.RUnlock()
	if s.instance == nil {
		return nil
	}
	return s.instance.trafficManager
}
