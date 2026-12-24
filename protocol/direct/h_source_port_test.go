package direct

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

type hPortConn struct {
	net.PacketConn
	port   int
	closed bool
}

func (c *hPortConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv6zero, Port: c.port} }
func (c *hPortConn) Close() error        { c.closed = true; return nil }

// hPortDialer opens sockets with the ports it is given.
type hPortDialer struct {
	parallelResolveDialer
	conns []*hPortConn
	next  int
}

func (d *hPortDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn := d.conns[d.next]
	if d.next > 0 && d.conns[d.next-1].closed {
		panic("the first socket must be held, or its port may come again")
	}
	d.next++
	return conn, nil
}

func (d *hPortDialer) ListenPacketWithDestination(ctx context.Context, destination M.Socksaddr) (net.PacketConn, netip.Addr, error) {
	conn, err := d.ListenPacket(ctx, destination)
	return conn, netip.Addr{}, err
}

func (d *hPortDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, _ []netip.Addr, _ *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	return d.ListenPacketWithDestination(ctx, destination)
}

func TestH_DirectUDPAvoidsSourcePort(t *testing.T) {
	defer func(old bool) { hSourcePortMayCollide = old }(hSourcePortMayCollide)
	hSourcePortMayCollide = true
	destination := M.ParseSocksaddr("192.0.2.1:53")
	for name, listen := range map[string]func(ctx context.Context, o *Outbound) (net.PacketConn, error){
		"packet": func(ctx context.Context, o *Outbound) (net.PacketConn, error) {
			return o.ListenPacket(ctx, destination)
		},
		"with destination": func(ctx context.Context, o *Outbound) (net.PacketConn, error) {
			conn, _, err := o.ListenPacketWithDestination(ctx, destination)
			return conn, err
		},
		"from the router": func(ctx context.Context, o *Outbound) (net.PacketConn, error) {
			conn, _, err := o.ListenSerialNetworkPacket(ctx, destination, nil, nil)
			return conn, err
		},
	} {
		t.Run(name, func(t *testing.T) {
			dialer := &hPortDialer{conns: []*hPortConn{{port: 5000}, {port: 5001}}}
			outbound := &Outbound{dialer: dialer, logger: log.NewNOPFactory().Logger()}
			ctx := adapter.WithContext(context.Background(), &adapter.InboundContext{Source: M.ParseSocksaddr("172.19.0.1:5000")})
			conn, err := listen(ctx, outbound)
			require.NoError(t, err)
			require.Equal(t, 5001, conn.LocalAddr().(*net.UDPAddr).Port)
			require.True(t, dialer.conns[0].closed)
			require.False(t, dialer.conns[1].closed)
		})
	}
}
