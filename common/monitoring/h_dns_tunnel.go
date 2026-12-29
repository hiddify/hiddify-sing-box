package monitoring

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// dnsTunnelTimeoutFactor scales every timeout of a test that goes over a DNS tunnel. A request
// takes several DNS exchanges each way there, and the server looks up the test URL's host on top,
// so a working one can need longer than the URL test timeout.
const dnsTunnelTimeoutFactor = 3

// timeoutFactor is dnsTunnelTimeoutFactor when the outbound's traffic goes over a DNS tunnel, else 1.
func (m *OutboundMonitoring) timeoutFactor(out adapter.Outbound) time.Duration {
	outbounds := m.reg().outbounds
	if adapter.OverDNSTunnel(out, func(tag string) (adapter.Outbound, bool) {
		state, loaded := outbounds[tag]
		if !loaded {
			return nil, false
		}
		return state.outbound, true
	}) {
		return dnsTunnelTimeoutFactor
	}
	return 1
}
