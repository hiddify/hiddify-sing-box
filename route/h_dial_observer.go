package route

import (
	"github.com/sagernet/sing-box/adapter"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// hDialObserver is what hears how the connections through the outbounds open (the outbound
// monitoring, for its failure check), or nil; set at start, as the monitoring is registered in
// box.New, after the connection manager.
func (m *ConnectionManager) hStartDialObserver() {
	m.hDial = service.FromContext[adapter.DialObserver](m.ctx)
}

// hObserveDial tells the dial observer how a connection through this opened: this is the
// outbound that opened it (the member a per-connection group chose, which dials through the
// connection manager itself), and the destination counts by host, so many connections to one
// site that fails are one failure.
func (m *ConnectionManager) hObserveDial(this N.Dialer, metadata *adapter.InboundContext, err error) {
	if m.hDial == nil {
		return
	}
	outbound, isOutbound := this.(adapter.Outbound)
	if !isOutbound {
		return
	}
	destination := metadata.Domain // one site behind several addresses is one failure
	if destination == "" {
		destination = metadata.Destination.AddrString()
	}
	m.hDial.ObserveDial(outbound.Tag(), destination, err)
}
