package dns

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/service"

	"github.com/miekg/dns"
)

// observeLookup tells the dial observer (the outbound monitoring, for its failure check) that
// transport gave no answer for a site's name, if it reaches its servers through an outbound.
func (c *Client) observeLookup(ctx context.Context, transport adapter.DNSTransport, message *dns.Msg, err error) {
	if c.dialObserver == nil || len(message.Question) == 0 {
		return
	}
	switch message.Question[0].Qtype {
	case dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS: // what an app asks before it opens a site
	default:
		return
	}
	if detour := c.detourOf(transport); detour != "" {
		name := FqdnToDomain(message.Question[0].Name)
		if router, isRouter := service.FromContext[adapter.Router](c.ctx).(adapter.SiteRouter); isRouter {
			route, routed := router.SiteOutbound(name, adapter.ContextFrom(ctx))
			if !routed {
				return // no outbound would carry the site
			}
			c.dialObserver.ObserveRoute(name, route)
		}
		c.dialObserver.ObserveLookupFailure(detour, name, err)
	}
}

// detourOf is the outbound a DNS server is reached through: of a group, the one all its servers
// share; "" when there is none, or not one alone.
func (c *Client) detourOf(transport adapter.DNSTransport) string {
	if referrer, isReferrer := transport.(adapter.Referrer); isReferrer {
		if detours, _ := referrer.References(); len(detours) == 1 {
			return detours[0]
		}
	}
	manager := service.FromContext[adapter.DNSTransportManager](c.ctx)
	if t := transport.Type(); t != C.DNSTypeGroup && t != C.DNSTypeMulti || manager == nil {
		return ""
	}
	var shared string
	for _, tag := range transport.Dependencies() {
		member, loaded := manager.Transport(tag)
		if !loaded {
			return ""
		}
		referrer, isReferrer := member.(adapter.Referrer)
		if !isReferrer {
			return ""
		}
		detours, _ := referrer.References()
		if len(detours) != 1 || shared != "" && shared != detours[0] {
			return ""
		}
		shared = detours[0]
	}
	return shared
}
