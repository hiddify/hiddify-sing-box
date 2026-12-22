package socks

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/common/dialer"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
)

// client is a SOCKS client whose UDP ASSOCIATE connects over one network only. With
// network_strategy "spread" its TCP connection could take another link than its UDP, which stays
// on the default one: the server then saw the UDP come from another address than the client's and
// dropped it (Xray, Dante and others do; RFC 1928 lets them).
type client struct {
	*socks.Client
}

func newClient(outboundDialer N.Dialer, serverAddr M.Socksaddr, version socks.Version, username string, password string) *client {
	return &client{socks.NewClient(&relayDialer{Dialer: outboundDialer, serverAddr: serverAddr}, serverAddr, version, username, password)}
}

func (c *client) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) == N.NetworkUDP {
		ctx = dialer.ContextWithoutSpread(ctx)
	}
	return c.Client.DialContext(ctx, network, destination)
}

func (c *client) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return c.Client.ListenPacket(dialer.ContextWithoutSpread(ctx), destination)
}

// relayDialer dials the UDP relay of a UDP ASSOCIATE. Many SOCKS5 servers answer with an
// unspecified BND.ADDR (0.0.0.0 or ::) to mean "the address you reached me on"; dialing it
// as is reaches the local machine instead, so use the server's address with the given port.
type relayDialer struct {
	N.Dialer
	serverAddr M.Socksaddr
}

func (d *relayDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) == N.NetworkUDP && destination.IsIP() && destination.Addr.IsUnspecified() {
		destination = M.Socksaddr{Addr: d.serverAddr.Addr, Fqdn: d.serverAddr.Fqdn, Port: destination.Port}
	}
	return d.Dialer.DialContext(ctx, network, destination)
}

func (d *relayDialer) Upstream() any {
	return d.Dialer
}
