package monitoring

import "github.com/sagernet/sing-box/adapter"

// HRelease lets the monitoring of a closed box go of its outbounds and their results (box.hRelease).
func (m *OutboundMonitoring) HRelease() {
	m.reloadAccess.Lock()
	m.registry.Store(newMonitoringRegistry())
	m.reloadAccess.Unlock()
	k := &m.keepTop
	k.access.Lock()
	defer k.access.Unlock()
	k.on, k.closed = false, true
	k.tags, k.loaded, k.batch, k.kept, k.guests, k.searching = nil, nil, nil, nil, nil, nil
	k.owners, k.pings = make(map[string]adapter.Outbound), make(map[string]*topPing)
}
