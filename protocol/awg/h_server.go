package awg

import (
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/service/oomkiller"
	transportAwg "github.com/sagernet/sing-box/transport/awg"
	tun "github.com/sagernet/sing-tun"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// A server (`listen_port`) routes the connections of its peers like any inbound's, as the WireGuard endpoint
// does. Only the system interface of useIntegratedTun did: in the built-in stack nothing took them, so the
// handshake was done and every connection was refused.
//
// An endpoint without `listen_port` is a client, and its server opens no connections to it: they are
// refused, as before.

var _ tun.Handler = (*Endpoint)(nil)

// serverOptions is asked when the device starts: the services of the box are there then.
func (w *Endpoint) serverOptions(listenPort uint16) func() transportAwg.ServerOpts {
	if listenPort == 0 {
		return nil
	}
	return func() transportAwg.ServerOpts {
		options := transportAwg.ServerOpts{Handler: w, MemoryPressure: oomkiller.MemoryPressure(w.ctx)}
		if networkManager := service.FromContext[adapter.NetworkManager](w.ctx); networkManager != nil {
			options.InterfaceFinder = networkManager.InterfaceFinder()
		}
		return options
	}
}

func (w *Endpoint) JudgeFlow(network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	user := w.peerUsers.Lookup(source.Addr())
	return w.peerUsers.EnterFlow(source.Addr(), user, w.judgeFlow(user, network, source, destination, firstPacket))
}

func (w *Endpoint) judgeFlow(user string, network uint8, source netip.AddrPort, destination netip.AddrPort, firstPacket []byte) tun.FlowVerdict {
	for _, prefix := range w.address {
		if destination.Addr() == prefix.Addr() {
			return adapter.JudgeInboundHostFlow(w.ctx, w.router, adapter.InboundContext{Inbound: w.Tag(), InboundType: w.Type(), User: user}, service.FromContext[adapter.NetworkManager](w.ctx), w.logger, network, source, destination)
		}
	}
	return adapter.JudgeFlow(w.router, adapter.InboundContext{Inbound: w.Tag(), InboundType: w.Type(), User: user}, network, source, destination, firstPacket)
}

func (w *Endpoint) NewDNSPacket(payload []byte, source M.Socksaddr, destination M.Socksaddr, writer N.PacketWriter) {
	ctx := log.ContextWithNewID(w.ctx)
	metadata := adapter.InboundContext{
		Inbound:     w.Tag(),
		InboundType: w.Type(),
		Network:     N.NetworkUDP,
		Source:      source,
		Destination: destination,
		User:        w.peerUsers.Lookup(source.Addr),
		Protocol:    C.ProtocolDNS,
	}
	w.logger.InfoContext(ctx, "inbound DNS packet from ", source)
	w.router.HijackDNSPacket(ctx, payload, writer, metadata)
}
