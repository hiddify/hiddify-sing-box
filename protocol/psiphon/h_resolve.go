package psiphon

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
)

// resolveEdge looks up a server name of a CDN for the scanner, the way the outbound's dialer
// resolves its own servers: with its domain resolver, or the default one. Left to the DNS rules, the
// query may go to a server behind this very outbound (a remote DNS through a proxy that dials
// through Psiphon), which waits for the tunnel the scan is for: every lookup failed with "no active
// tunnels", and the scan had no seeds (hiddify-app#3215). The resolver is looked up each time: a hot
// reload replaces the DNS servers.
func (h *Outbound) resolveEdge(ctx context.Context, name string) ([]netip.Addr, error) {
	options, err := dialer.NewDNSQueryOptions(h.ctx, h.options.DomainResolver, false)
	if err != nil {
		return nil, err
	}
	options.Strategy = C.DomainStrategyIPv4Only // the tunnel core fronts over IPv4 only
	return h.dnsRouter.Lookup(ctx, name, options)
}
