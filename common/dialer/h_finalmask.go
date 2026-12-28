package dialer

import (
	"context"
	"net"
	"net/netip"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/decoy222"
	"github.com/sagernet/sing-box/hiddify/finalmask"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// H: newFinalMaskDialer opens every connection of dialer through the Xray-style final mask.
// It keeps ParallelNetworkDialer (asserted by the resolve dialer and the direct outbound) and
// deliberately has no Upstream: common.Cast must not reach the inner dialer and open sockets
// without the masks.
func newFinalMaskDialer(ctx context.Context, dialer N.Dialer, masks *finalmask.Masks) N.Dialer {
	if masks == nil {
		return dialer
	}
	maskDialer := finalMaskDialer{dialer: dialer, masks: masks}
	if factory := service.FromContext[log.Factory](ctx); factory != nil {
		maskDialer.logger = factory.NewLogger("final-mask")
	}
	if parallelDialer, isParallel := dialer.(ParallelNetworkDialer); isParallel {
		return &finalMaskParallelDialer{finalMaskDialer: maskDialer, parallel: parallelDialer}
	}
	return &maskDialer
}

type finalMaskDialer struct {
	dialer N.Dialer
	masks  *finalmask.Masks
	logger log.ContextLogger
}

// context tells the masks where to log.
func (d *finalMaskDialer) context(ctx context.Context) context.Context {
	if d.logger == nil {
		return ctx
	}
	return decoy222.ContextWithLogger(ctx, d.logger)
}

func (d *finalMaskDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.masks.DialContext(d.context(ctx), network, destination, d.dialer.DialContext, d.dialer.ListenPacket)
}

func (d *finalMaskDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.masks.ListenPacket(ctx, destination, d.dialer.DialContext, d.dialer.ListenPacket)
}

type finalMaskParallelDialer struct {
	finalMaskDialer
	parallel ParallelNetworkDialer
}

// addressesFor gives the resolved addresses to a socket a mask opens to the destination the
// connection was asked for; a socket to another address is opened as it is.
func addressesFor(destination M.Socksaddr, target M.Socksaddr, destinationAddresses []netip.Addr) []netip.Addr {
	if target == destination {
		return destinationAddresses
	}
	return nil
}

// udpMaskAddresses gives the addresses of a domain the udp masks are applied to, one after the
// other. The masks get the address and not the domain, as they did when the resolve dialer gave
// them one address at a time: to a domain they open a connected socket (see dialUDPFunc in package
// finalmask), which cannot send to another address (udphop moves to another port on it), and the
// address a listened socket was opened for would not be known.
func (d *finalMaskParallelDialer) udpMaskAddresses(destination M.Socksaddr, destinationAddresses []netip.Addr) []netip.Addr {
	if !d.masks.HasUDP() || !destination.IsDomain() {
		return nil
	}
	return destinationAddresses
}

// DialParallelNetwork and ListenSerialNetworkPacket open every socket under the masks, those a
// mask opens itself included, on the resolved addresses and the interfaces of the strategy.
func (d *finalMaskParallelDialer) DialParallelNetwork(ctx context.Context, network string, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy, fallbackDelay time.Duration) (net.Conn, error) {
	if N.NetworkName(network) == N.NetworkUDP {
		if addresses := d.udpMaskAddresses(destination, destinationAddresses); len(addresses) > 0 {
			var errors []error
			for _, address := range addresses {
				conn, err := d.DialParallelNetwork(ctx, network, M.SocksaddrFrom(address, destination.Port), nil, strategy, fallbackDelay)
				if err == nil {
					return conn, nil
				}
				errors = append(errors, err)
			}
			return nil, E.Errors(errors...)
		}
	}
	dial := func(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
		return d.parallel.DialParallelNetwork(ctx, network, target, addressesFor(destination, target, destinationAddresses), strategy, fallbackDelay)
	}
	listen := func(ctx context.Context, target M.Socksaddr) (net.PacketConn, error) {
		packetConn, _, err := d.parallel.ListenSerialNetworkPacket(ctx, target, addressesFor(destination, target, destinationAddresses), strategy)
		return packetConn, err
	}
	return d.masks.DialContext(d.context(ctx), network, destination, dial, listen)
}

func (d *finalMaskParallelDialer) ListenSerialNetworkPacket(ctx context.Context, destination M.Socksaddr, destinationAddresses []netip.Addr, strategy *C.NetworkStrategy) (net.PacketConn, netip.Addr, error) {
	if addresses := d.udpMaskAddresses(destination, destinationAddresses); len(addresses) > 0 {
		var errors []error
		for _, address := range addresses {
			packetConn, _, err := d.ListenSerialNetworkPacket(ctx, M.SocksaddrFrom(address, destination.Port), nil, strategy)
			if err == nil {
				return packetConn, address, nil
			}
			errors = append(errors, err)
		}
		return nil, netip.Addr{}, E.Errors(errors...)
	}
	var selected netip.Addr
	dial := func(ctx context.Context, network string, target M.Socksaddr) (net.Conn, error) {
		return d.parallel.DialParallelNetwork(ctx, network, target, addressesFor(destination, target, destinationAddresses), strategy, 0)
	}
	listen := func(ctx context.Context, target M.Socksaddr) (net.PacketConn, error) {
		packetConn, address, err := d.parallel.ListenSerialNetworkPacket(ctx, target, addressesFor(destination, target, destinationAddresses), strategy)
		if err == nil && target == destination {
			selected = address
		}
		return packetConn, err
	}
	packetConn, err := d.masks.ListenPacket(ctx, destination, dial, listen)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	return packetConn, selected, nil
}
