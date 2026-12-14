package route

import (
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/winpowrprof"
)

// H: what the network manager keeps for Hiddify: the scope of the started manager (for what a hot
// reload starts later), and the sleep/wake handling shared by the Windows power events and the
// Linux logind signals.

type hNetworkState struct {
	access sync.Mutex
	scope  *adapter.Scope // the scope of the post-start stage, nil before
}

// hPostStart runs at the end of the post-start stage: it keeps the scope and starts the sleep and
// wake listener of the platform (logind on desktop Linux; Windows has its own, upstream).
func (r *NetworkManager) hPostStart(scope *adapter.Scope) {
	r.hNetwork.access.Lock()
	r.hNetwork.scope = scope
	r.hNetwork.access.Unlock()
	r.hStartPowerListener(scope)
}

// hAddToScope has cleanup run when the manager closes. A cleanup added while or after the scope
// closes runs at once (once), so nothing a hot reload started outlives the box. It returns false,
// after running cleanup, when the manager is not started or already closed.
func (r *NetworkManager) hAddToScope(cleanup func() error) bool {
	r.hNetwork.access.Lock()
	scope := r.hNetwork.scope
	r.hNetwork.access.Unlock()
	if scope == nil {
		_ = cleanup()
		return false
	}
	var once sync.Once
	closeOnce := func() error {
		var err error
		once.Do(func() { err = cleanup() })
		return err
	}
	scope.Add(closeOnce)
	if scope.Context().Err() != nil {
		_ = closeOnce()
		return false
	}
	return true
}

// hDeviceSuspend is the device going to sleep: connections are closed and everything waits for
// the wake, as on a Windows suspend event.
func (r *NetworkManager) hDeviceSuspend() {
	r.notifyWindowsPowerEvent(winpowrprof.EVENT_SUSPEND)
}

// hDeviceResume is the device awake again: the network is reset in the background and the
// monitoring tests every outbound again, as on a Windows resume event. It resumes even when no
// suspend was seen (a resume event is a real resume).
func (r *NetworkManager) hDeviceResume() {
	r.notifyWindowsPowerEvent(winpowrprof.EVENT_RESUME_AUTOMATIC)
}
