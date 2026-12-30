package monitoring

import "github.com/sagernet/sing-box/adapter"

// HRelease lets the monitoring of a closed box go of its outbounds and their results (box.hRelease).
func (m *OutboundMonitoring) HRelease() {
	m.reloadAccess.Lock()
	m.registry.Store(newMonitoringRegistry())
	m.reloadAccess.Unlock()
	m.serverIPs.access.Lock()
	m.serverIPs.byIP = nil
	m.serverIPs.access.Unlock()
	for _, k := range m.keepTops() {
		k.release()
	}
}

func (k *keepTopState) release() {
	k.access.Lock()
	defer k.access.Unlock()
	k.closed.Store(true)
	k.on = false
	k.tellLocked()
	k.tags, k.groups, k.loaded, k.batch, k.kept, k.guests, k.searching = nil, nil, nil, nil, nil, nil, nil
	k.owners, k.pings = make(map[string]adapter.Outbound), make(map[string]*topPing)
}
