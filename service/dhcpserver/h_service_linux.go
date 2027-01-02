//go:build linux && !android

package dhcpserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"strconv"
	"syscall"
	"time"

	"github.com/sagernet/netlink"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/nclient4"
	"golang.org/x/sys/unix"
)

const (
	supported    = true
	probeTimeout = 3 * time.Second
)

// prepareInterface brings the interface up with its address. restore takes the address off again when
// it was not there before.
func prepareInterface(name string, address netip.Prefix) (restore func(), err error) {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return nil, E.Cause(err, "interface ", name)
	}
	restore = func() {}
	addresses, err := netlink.AddrList(link, netlink.FAMILY_V4)
	if err != nil {
		return nil, err
	}
	present := false
	for _, current := range addresses {
		ip, _ := netip.AddrFromSlice(current.IP)
		present = present || ip.Unmap() == address.Addr()
	}
	if !present {
		added := &netlink.Addr{IPNet: &net.IPNet{IP: address.Addr().AsSlice(), Mask: net.CIDRMask(address.Bits(), 32)}}
		err = netlink.AddrAdd(link, added)
		if err != nil {
			return nil, E.Cause(err, "add ", address, " to ", name)
		}
		restore = func() { netlink.AddrDel(link, added) }
	}
	if link.Attrs().Flags&net.FlagUp == 0 {
		err = netlink.LinkSetUp(link)
		if err != nil {
			restore()
			return nil, E.Cause(err, "bring up ", name)
		}
	}
	return restore, nil
}

func listen(ctx, boxCtx context.Context, name string, port int) (net.PacketConn, error) {
	config := net.ListenConfig{Control: control.Append(
		control.BindToInterface(control.NewDefaultInterfaceFinder(), name, -1),
		func(network, address string, conn syscall.RawConn) error {
			return control.Raw(conn, func(fd uintptr) error {
				return os.NewSyscallError("setsockopt", unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1))
			})
		},
	)}
	// the answers must not go into this box's own TUN
	if networkManager := service.FromContext[adapter.NetworkManager](boxCtx); networkManager != nil {
		config.Control = control.Append(config.Control, networkManager.AutoRedirectOutputMarkFunc())
	}
	return config.ListenPacket(ctx, "udp4", ":"+strconv.Itoa(port))
}

// findServer asks the network for an address, as a device does, and returns the server that offers one.
// It reads the frames themselves: the kernel drops the answer of a server whose network it has no
// route to (rp_filter), which is the usual case here.
func findServer(ctx context.Context, name string) (netip.Addr, error) {
	client, err := nclient4.New(name, nclient4.WithTimeout(probeTimeout/3), nclient4.WithRetry(3))
	if err != nil {
		return netip.Addr{}, err
	}
	defer client.Close()
	offer, err := client.DiscoverOffer(ctx, dhcpv4.WithBroadcast(true))
	if errors.Is(err, nclient4.ErrNoResponse) {
		return netip.Addr{}, nil
	}
	if err != nil {
		return netip.Addr{}, err
	}
	if server := addressOf(offer.ServerIdentifier()); server.IsValid() {
		return server, nil
	}
	return netip.Addr{}, E.New("an answer without the address of its server")
}
