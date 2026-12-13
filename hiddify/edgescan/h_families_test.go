package edgescan

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// hFamiliesManager is a network manager whose default interface has addresses.
type hFamiliesManager struct {
	adapter.NetworkManager
	addresses []netip.Prefix
}

func (m hFamiliesManager) DefaultNetworkInterface() *adapter.NetworkInterface {
	return &adapter.NetworkInterface{Interface: control.Interface{Addresses: m.addresses}}
}

func hFamiliesContext(addresses ...string) context.Context {
	var prefixes []netip.Prefix
	for _, address := range addresses {
		prefixes = append(prefixes, netip.MustParsePrefix(address))
	}
	return service.ContextWith[adapter.NetworkManager](context.Background(), hFamiliesManager{addresses: prefixes})
}

func TestH_LocalFamilies(t *testing.T) {
	ipv4, ipv6 := LocalFamilies(context.Background())
	require.True(t, ipv4 && ipv6, "no network manager: both")
	ipv4, ipv6 = LocalFamilies(hFamiliesContext("192.168.1.10/24", "fe80::1/64"))
	require.True(t, ipv4)
	require.False(t, ipv6, "a link-local address is no route")
	ipv4, ipv6 = LocalFamilies(hFamiliesContext())
	require.True(t, ipv4 && ipv6, "addresses unknown: both")
	ipv4, ipv6 = LocalFamilies(hFamiliesContext("2001:db8::5/64"))
	require.False(t, ipv4)
	require.True(t, ipv6)
}

// A last way over IPv6 is not probed on a network with IPv4 only; one over IPv4 is probed on any
// network, and so is an IPv6 one where IPv6 is there or the families are unknown.
func TestH_TryLastWaySkipsMissingFamily(t *testing.T) {
	v6 := netip.MustParseAddrPort("[2606:4700:103::1]:443")
	v4 := netip.MustParseAddrPort("162.159.198.1:443")
	probes := 0
	probe := func(context.Context, netip.AddrPort) (time.Duration, error) {
		probes++
		return time.Millisecond, nil
	}
	_, err := TryLastWay(hFamiliesContext("192.168.1.10/24"), probe, v6)
	require.Error(t, err)
	require.True(t, errors.Is(err, errNoIPv6))
	require.Zero(t, probes, "no probe that cannot answer")

	_, err = TryLastWay(hFamiliesContext("2001:db8::5/64"), probe, v4)
	require.NoError(t, err, "IPv4 is never skipped: 464XLAT carries it on an IPv6-only network")
	_, err = TryLastWay(hFamiliesContext("192.168.1.10/24", "2001:db8::5/64"), probe, v6)
	require.NoError(t, err)
	_, err = TryLastWay(context.Background(), probe, v6)
	require.NoError(t, err)
	_, err = TryLastWay(hFamiliesContext("192.168.1.10/24"), probe, netip.MustParseAddrPort("[::ffff:162.159.198.1]:443"))
	require.NoError(t, err, "an IPv4-mapped address is IPv4")
	require.Equal(t, 4, probes)
}
