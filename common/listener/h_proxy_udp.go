package listener

import (
	"net"

	"github.com/sagernet/sing-box/common/proxyproto"
)

// hAnnounced reads who is behind a relay, before any mask: the relay does not know the masks.
// The header was never needed on UDP, and it still is not: without one the address of the
// packet counts.
func (l *Listener) hAnnounced(conn net.PacketConn) net.PacketConn {
	udpConn, isUDP := conn.(*net.UDPConn)
	if !isUDP || !l.listenOptions.ProxyProtocol && !l.listenOptions.ProxyProtocolAcceptNoHeader {
		return conn
	}
	return proxyproto.NewPacketConn(proxyproto.InboundFrom(l.ctx), udpConn)
}
