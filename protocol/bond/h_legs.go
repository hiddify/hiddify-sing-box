//go:build with_bond

package bond

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
)

// A bond's legs are its own: no manager knows them, so what the managers tell or ask an outbound
// or an inbound goes through the bond to them.

var (
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
	_ adapter.Referrer                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Inbound)(nil)
	_ adapter.Referrer                = (*Inbound)(nil)
)

// domainResolver is the DNS server a leg resolves its server with, empty for the default one.
func domainResolver(options any) string {
	wrapper, isWrapper := options.(option.DialerOptionsWrapper)
	if !isWrapper {
		return ""
	}
	resolver := wrapper.TakeDialerOptions().DomainResolver
	if resolver == nil {
		return ""
	}
	return resolver.Server
}

// References are the outbounds and DNS servers the legs use. Without them the detour of a leg
// counted as unused, and its idle connections were closed again and again.
func (h *Outbound) References() (outbounds []string, dnsServers []string) {
	dnsServers = append(dnsServers, h.domainResolvers...)
	for _, leg := range h.outbounds {
		referrer, isReferrer := leg.(adapter.Referrer)
		if !isReferrer {
			outbounds = append(outbounds, leg.Dependencies()...)
			continue
		}
		legOutbounds, legServers := referrer.References()
		outbounds = append(outbounds, legOutbounds...)
		dnsServers = append(dnsServers, legServers...)
	}
	return
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	for _, leg := range h.outbounds {
		if keeper, isKeeper := leg.(adapter.IdleConnectionKeeper); isKeeper {
			keeper.SetKeepIdleConnections(keep)
		}
	}
}

func (h *Outbound) CloseIdleConnections() {
	for _, leg := range h.outbounds {
		if keeper, isKeeper := leg.(adapter.IdleConnectionKeeper); isKeeper {
			keeper.CloseIdleConnections()
		}
	}
}

// InterfaceUpdated tells the legs that the network changed. Without it a leg with a shared
// connection (QUIC, HTTP/2, multiplex) stayed on the one of the old network.
func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	for _, leg := range h.outbounds {
		if listener, isListener := leg.(adapter.InterfaceUpdateListener); isListener {
			listener.InterfaceUpdated(ctx)
		}
	}
}

// References are the outbounds and DNS servers the legs use, for example a handshake detour.
func (h *Inbound) References() (outbounds []string, dnsServers []string) {
	for _, leg := range h.inbounds {
		if referrer, isReferrer := leg.(adapter.Referrer); isReferrer {
			legOutbounds, legServers := referrer.References()
			outbounds = append(outbounds, legOutbounds...)
			dnsServers = append(dnsServers, legServers...)
		}
	}
	return
}

func (h *Inbound) InterfaceUpdated(ctx context.Context) {
	for _, leg := range h.inbounds {
		if listener, isListener := leg.(adapter.InterfaceUpdateListener); isListener {
			listener.InterfaceUpdated(ctx)
		}
	}
}
