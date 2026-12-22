package monitoring

// ClockChanged tests every outbound again after the time the outbounds send was corrected: the
// ones that send it (Shadowsocks 2022, VMess, REALITY) failed with the wrong one. When no outbound
// of keep top answered, its pick starts over at once, without the wait between two rounds.
func (m *OutboundMonitoring) ClockChanged() {
	m.NetworkChanged()
	k := &m.keepTop
	k.access.Lock()
	defer k.access.Unlock()
	if m.ctx.Err() != nil || k.options == nil || !k.on {
		return
	}
	for _, ping := range k.pings {
		if ping != nil && ping.pick != 0 && pingAlive(ping.Delay) {
			return
		}
	}
	for _, ping := range k.pings {
		if ping != nil {
			ping.pick = 0
		}
	}
	m.keepTopStepLocked(topOrder{restart: true})
}
