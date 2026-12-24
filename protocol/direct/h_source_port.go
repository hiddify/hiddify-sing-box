package direct

import (
	"net"

	C "github.com/sagernet/sing-box/constant"
	M "github.com/sagernet/sing/common/metadata"
)

// On macOS and iOS a UDP socket of the direct outbound may get the port the app itself uses: IPv6
// ports are picked there without a look at the IPv4 sockets. The socket listens on every address,
// the TUN one included, so once the app has closed its own, the answers the TUN sends back to the
// app reach the outbound, which sends them back to the app, and so on for good.

var hSourcePortMayCollide = C.IsDarwin

// hSourcePortCollides reports whether the socket got the port of the connection it serves.
func hSourcePortCollides(conn net.PacketConn, source M.Socksaddr) bool {
	if !hSourcePortMayCollide || source.Port == 0 {
		return false
	}
	address := conn.LocalAddr()
	return address != nil && M.SocksaddrFromNet(address).Port == source.Port
}
