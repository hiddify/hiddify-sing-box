package monitoring

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service/pause"
)

// A network change has every outbound tested again (NetworkChanged). While the device sleeps nobody
// looks at the results, and a phone on a poor mobile line loses its network and gets it back again and
// again: each time all servers of the profile were tested, through each test URL when none answered,
// which can keep its radio on (hiddify-app #3176). The regular cycles rest during a sleep, so these tests do
// too: however often the network changed, the wake has one retest. Until then a connection that the
// group's server does not open is tried through others, as always (failover_delay).

// retestAsleep reports that the retest waits for the wake, which was told of it.
func (m *OutboundMonitoring) retestAsleep() bool {
	if m.pause == nil {
		return false
	}
	m.retestOnWake.Store(true) // before the look: a wake in between finds it
	if m.pause.IsDevicePaused() {
		return true
	}
	return !m.retestOnWake.Swap(false) // false: the wake took it, and tests
}

// retestFollowPause has the retest that a sleep held back run after the wake, until scope closes.
func (m *OutboundMonitoring) retestFollowPause(scope *adapter.Scope) {
	if m.pause == nil {
		return
	}
	element := m.pause.RegisterCallback(func(event int) {
		if event == pause.EventDeviceWake && m.retestOnWake.Swap(false) {
			go m.NetworkChanged() // one retest with that of a network reset at the wake; the pause manager holds its lock
		}
	})
	scope.Add(func() error {
		m.pause.UnregisterCallback(element)
		return nil
	})
}
