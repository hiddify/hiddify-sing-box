package monitoring

import (
	"context"

	"github.com/sagernet/sing-box/common/urltest"
)

// measureJitterOf times a few round trips over one connection through out after its URL test
// answered (option measure_jitter), for a balancer that ranks by jitter. When it cannot tell,
// the outbound keeps the jitter it had: a test server that closes the connection says nothing
// about the outbound.
func (m *OutboundMonitoring) measureJitterOf(ctx context.Context, out *outboundState, link string, known uint16) uint16 {
	jitterContext, cancel := context.WithTimeout(ctx, m.timeoutFactor(out.outbound)*m.urlTestTimeout)
	defer cancel()
	jitter, err := urltest.URLTestJitter(jitterContext, link, out.outbound)
	if err != nil {
		m.logger.Debug("outbound ", out.outbound.Tag(), ": jitter not measured: ", err)
		return known
	}
	return jitter
}
