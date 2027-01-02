package dhcpserver

import (
	"net"
	"net/netip"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

type handler struct {
	logger    logger.Logger
	pool      *pool
	mask      net.IPMask
	dns       []net.IP
	leaseTime time.Duration
}

func addressOf(ip net.IP) netip.Addr {
	address, _ := netip.AddrFromSlice(ip)
	address = address.Unmap()
	if address.IsUnspecified() {
		return netip.Addr{}
	}
	return address
}

// handle answers a message of a device; nil when it gets no answer.
func (h *handler) handle(request *dhcpv4.DHCPv4, now time.Time) (*dhcpv4.DHCPv4, error) {
	if request.OpCode != dhcpv4.OpcodeBootRequest || len(request.ClientHWAddr) != len(macAddress{}) {
		return nil, nil
	}
	client := macAddress(request.ClientHWAddr)
	self := net.IP(h.pool.self.AsSlice())
	requested := addressOf(request.RequestedIPAddress())
	server := addressOf(request.ServerIdentifier())
	switch request.MessageType() {
	case dhcpv4.MessageTypeDiscover:
		address, ok := h.pool.offer(client, requested, now)
		if !ok {
			return nil, E.New("no free address for ", request.ClientHWAddr, ": all ", h.pool.size, " are in use")
		}
		return h.reply(request, dhcpv4.MessageTypeOffer, address)
	case dhcpv4.MessageTypeRequest:
		if server.IsValid() && server != h.pool.self {
			h.pool.release(client, now) // it took the offer of another server
			return nil, nil
		}
		address := requested
		if !address.IsValid() {
			address = addressOf(request.ClientIPAddr)
		}
		if address.IsValid() && h.pool.take(address, client, h.leaseTime, now) {
			h.logger.Info("address ", address, " for ", request.ClientHWAddr, " ", request.HostName())
			return h.reply(request, dhcpv4.MessageTypeAck, address)
		}
		return dhcpv4.NewReplyFromRequest(request,
			dhcpv4.WithMessageType(dhcpv4.MessageTypeNak),
			dhcpv4.WithOption(dhcpv4.OptServerIdentifier(self)))
	case dhcpv4.MessageTypeInform:
		return h.reply(request, dhcpv4.MessageTypeAck, netip.Addr{})
	case dhcpv4.MessageTypeRelease:
		h.pool.release(client, now)
	case dhcpv4.MessageTypeDecline:
		h.logger.Warn("address ", requested, " is in use by a device that did not get it here")
		h.pool.decline(client, requested, now)
	}
	return nil, nil
}

func (h *handler) reply(request *dhcpv4.DHCPv4, kind dhcpv4.MessageType, address netip.Addr) (*dhcpv4.DHCPv4, error) {
	self := net.IP(h.pool.self.AsSlice())
	modifiers := []dhcpv4.Modifier{
		dhcpv4.WithMessageType(kind),
		dhcpv4.WithOption(dhcpv4.OptServerIdentifier(self)),
		dhcpv4.WithNetmask(h.mask),
		dhcpv4.WithOption(dhcpv4.OptRouter(self)),
		dhcpv4.WithOption(dhcpv4.OptDNS(h.dns...)),
	}
	if address.IsValid() { // not in the answer to an inform
		modifiers = append(modifiers, dhcpv4.WithYourIP(address.AsSlice()), dhcpv4.WithLeaseTime(uint32(h.leaseTime/time.Second)))
	}
	return dhcpv4.NewReplyFromRequest(request, modifiers...)
}

// destinationOf is where the answer goes (RFC 2131, section 4.1). A device without an address gets it
// as a broadcast: it can not answer ARP yet.
func destinationOf(request, reply *dhcpv4.DHCPv4) *net.UDPAddr {
	switch {
	case addressOf(request.GatewayIPAddr).IsValid():
		return &net.UDPAddr{IP: request.GatewayIPAddr, Port: dhcpv4.ServerPort}
	case addressOf(request.ClientIPAddr).IsValid() && reply.MessageType() != dhcpv4.MessageTypeNak:
		return &net.UDPAddr{IP: request.ClientIPAddr, Port: dhcpv4.ClientPort}
	}
	return &net.UDPAddr{IP: net.IPv4bcast, Port: dhcpv4.ClientPort}
}
