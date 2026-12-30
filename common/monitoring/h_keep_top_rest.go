package monitoring

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service/pause"
)

// Keep top has timers of its own (the hold between two rounds, the looks at the ones at rest),
// and they follow the schedule's rule: nothing is tested while the device sleeps or has no network,
// nor when no connection was made for idle_timeout. No new pick starts then, and one that has gone
// through all of them for nothing does not go through them again. The first round of a pick under
// way still ends, as it is one look at each: the pick at start is never held, and KeepTopSearching,
// for which the app waits, always comes to an end.
//
// A wake, or the first connection after an idle time, looks again at once (keepTopWoken): the times
// that passed meanwhile are due, and a round that found nothing starts over.

// keepTopResting reports that no new tests are to be started for now.
func (m *OutboundMonitoring) keepTopResting() bool {
	if m.pause != nil && (m.pause.IsDevicePaused() || m.pause.IsNetworkPaused()) {
		return true
	}
	return m.unused()
}

// unused reports that no connection was made for idle_timeout.
func (m *OutboundMonitoring) unused() bool {
	last := m.lastActive.Load()
	return !last.IsZero() && time.Since(last) > m.idle()
}

// keepTopFollowPause has keep top look again when the device or the network wakes, until scope closes.
func (m *OutboundMonitoring) keepTopFollowPause(scope *adapter.Scope) {
	if m.pause == nil {
		return
	}
	element := m.pause.RegisterCallback(func(event int) {
		if event == pause.EventDeviceWake || event == pause.EventNetworkWake {
			go m.keepTopWoken() // the pause manager holds its lock
		}
	})
	scope.Add(func() error {
		m.pause.UnregisterCallback(element)
		return nil
	})
}

// keepTopWoken goes on where keep top rested.
func (m *OutboundMonitoring) keepTopWoken() {
	if !m.parkLazy.Load() || m.ctx.Err() != nil {
		return
	}
	for _, k := range m.keepTops() {
		m.keepTopWokenOf(k)
	}
}

func (m *OutboundMonitoring) keepTopWokenOf(k *keepTopState) {
	k.access.Lock()
	defer k.access.Unlock()
	if k.on && k.picking && k.round > 0 && !m.keepTopResting() && m.keepTopStartOverLocked(k) {
		return
	}
	// also a pick whose outbounds answered but could not be kept, as their places are not known: the
	// sleep cancelled the lookups, and stopped the timer of the wait between two rounds
	m.keepTopEvaluateLocked(k)
}

// keepTopStartOverLocked starts the pick over when no outbound answered in it, without the wait
// between two rounds, and tests all of them again: what they failed for has changed. It reports
// whether it did.
func (m *OutboundMonitoring) keepTopStartOverLocked(k *keepTopState) bool {
	for _, ping := range k.pings {
		if ping != nil && ping.pick != 0 && pingAlive(ping.Delay) {
			return false
		}
	}
	for _, ping := range k.pings {
		if ping != nil {
			ping.pick = 0
		}
	}
	m.keepTopStepLocked(k, topOrder{restart: true})
	return true
}

// keepTopAsked is told of a test somebody asked for: it is use, so keep top may act on its result.
func (m *OutboundMonitoring) keepTopAsked() {
	unused := m.unused()
	m.lastActive.Store(time.Now())
	if unused {
		go m.keepTopWoken()
	}
}
