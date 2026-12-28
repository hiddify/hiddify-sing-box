package dialer

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/mend"
	"github.com/sagernet/sing-box/hiddify/mendlink"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// mendDialer sends what a proxy sends to its server through package mendlink. It has no Upstream, as finalMaskDialer.
type mendDialer struct {
	ctx      context.Context // the box's
	dialer   N.Dialer
	password string

	access  sync.Mutex
	clients map[M.Socksaddr]*mendlink.Client // by server
}

func newMendDialer(ctx context.Context, dialer N.Dialer, options *option.MendOptions) (N.Dialer, error) {
	if !options.IsEnabled() {
		return dialer, nil
	}
	if options.Password == "" {
		return nil, E.New("mend: missing password")
	}
	return &mendDialer{ctx: ctx, dialer: dialer, password: options.Password, clients: make(map[M.Socksaddr]*mendlink.Client)}, nil
}

func (d *mendDialer) packets(ctx context.Context, destination M.Socksaddr) (net.PacketConn, net.Addr, error) {
	conn, err := d.dialer.DialContext(ctx, N.NetworkUDP, destination)
	if err != nil {
		return nil, nil, err
	}
	return bufio.NewUnbindPacketConn(conn), conn.RemoteAddr(), nil
}

func (d *mendDialer) client(destination M.Socksaddr) *mendlink.Client {
	d.access.Lock()
	defer d.access.Unlock()
	client := d.clients[destination]
	if client == nil {
		client = mendlink.NewClient(d.ctx, d.password)
		client.Packets = func(ctx context.Context) (net.PacketConn, net.Addr, error) { return d.packets(ctx, destination) }
		client.TCP = func(ctx context.Context) (net.Conn, error) {
			return d.dialer.DialContext(ctx, N.NetworkTCP, destination)
		}
		d.clients[destination] = client
	}
	return client
}

func (d *mendDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if N.NetworkName(network) == N.NetworkTCP {
		return d.client(destination).DialTCP(ctx)
	}
	packetConn, err := d.ListenPacket(ctx, destination)
	if err != nil {
		return nil, err
	}
	return bufio.NewBindPacketConn(packetConn, destination), nil
}

func (d *mendDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, _, err := d.packets(ctx, destination)
	if err != nil {
		return nil, err
	}
	mended, err := mend.NewConn(conn, d.password, false, 0)
	if err != nil {
		conn.Close()
		return nil, err
	}
	return mended, nil
}

// the resolve dialer asks for these where the system chooses networks (Android, iOS); each address is tried in turn

func (d *mendDialer) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, _ *C.NetworkStrategy, _ time.Duration) (net.Conn, error) {
	if len(destinationAddresses) == 0 {
		return d.DialContext(ctx, network, destination)
	}
	return N.DialSerial(ctx, d, network, destination, destinationAddresses)
}

func (d *mendDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, _ *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	if len(destinationAddresses) == 0 {
		conn, err := d.ListenPacket(ctx, destination)
		return conn, netip.Addr{}, err
	}
	return N.ListenSerial(ctx, d, destination, destinationAddresses)
}
