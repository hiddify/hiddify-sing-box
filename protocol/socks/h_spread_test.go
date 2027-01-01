package socks

import (
	"context"
	"errors"
	"syscall"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/linkspread"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// hSpreadNetwork is a network manager with network_strategy "spread" that counts how often its
// links are asked for, and lets no socket connect.
type hSpreadNetwork struct {
	adapter.NetworkManager
	asked int
}

func (n *hSpreadNetwork) InterfaceFinder() control.InterfaceFinder {
	return control.NewDefaultInterfaceFinder()
}
func (n *hSpreadNetwork) AutoDetectInterface() bool { return true }
func (n *hSpreadNetwork) AutoDetectInterfaceFunc(**control.Interface) control.Func {
	return func(string, string, syscall.RawConn) error { return errors.New("no network in this test") }
}
func (n *hSpreadNetwork) AutoRedirectOutputMarkFunc() control.Func { return nil }
func (n *hSpreadNetwork) DefaultOptions() adapter.NetworkOptions {
	strategy := C.NetworkStrategySpread
	return adapter.NetworkOptions{NetworkStrategy: &strategy}
}
func (n *hSpreadNetwork) SpreadPool() *linkspread.Pool { return linkspread.NewPool() }
func (n *hSpreadNetwork) SpreadLinks() []linkspread.Link {
	n.asked++
	return nil
}

// The TCP connection of a UDP ASSOCIATE is not spread: the server takes the UDP, which stays on the
// default link, only from the address that connection came from. A TCP connection is spread.
func TestH_SOCKSUDPAssociateStaysOnOneLink(t *testing.T) {
	network := &hSpreadNetwork{}
	ctx := service.ContextWith[adapter.NetworkManager](context.Background(), network)
	outbound, err := dialer.NewDefault(ctx, option.DialerOptions{})
	require.NoError(t, err)
	client := newClient(outbound, M.ParseSocksaddr("203.0.113.1:1080"), socks.Version5, "", "")
	destination := M.ParseSocksaddr("1.1.1.1:53")

	_, err = client.DialContext(ctx, N.NetworkTCP, destination)
	require.Error(t, err)
	require.Equal(t, 1, network.asked, "a TCP connection may take any link")
	_, err = client.DialContext(ctx, N.NetworkUDP, destination)
	require.Error(t, err)
	_, err = client.ListenPacket(ctx, destination)
	require.Error(t, err)
	require.Equal(t, 1, network.asked, "a UDP association was spread")
}
