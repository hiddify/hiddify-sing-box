//go:build with_gvisor

package masque

import (
	"context"
	"net/netip"
	"testing"

	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// A device with an address of one family refuses the other with an error, for a UDP listen as for
// a dial: the listen took the missing address as it was, a panic that ended the process.
func TestH_StackDeviceWithoutAddressOfFamily(t *testing.T) {
	for _, test := range []struct{ local, other, same, missing string }{
		{"172.16.0.2/32", "2606:4700::1111", "1.1.1.1", "missing IPv6 local address"},
		{"2606:4700:110::2/128", "1.1.1.1", "2606:4700::1111", "missing IPv4 local address"},
	} {
		device, err := newStackDevice(DeviceOptions{
			Context: context.Background(),
			Logger:  logger.NOP(),
			MTU:     DefaultMTU,
			Address: []netip.Prefix{netip.MustParsePrefix(test.local)},
		})
		require.NoError(t, err)
		t.Cleanup(func() { device.Close() })
		_, err = device.ListenPacket(t.Context(), M.ParseSocksaddrHostPort(test.other, 53))
		require.ErrorContains(t, err, test.missing)
		_, err = device.DialContext(t.Context(), N.NetworkUDP, M.ParseSocksaddrHostPort(test.other, 53))
		require.ErrorContains(t, err, test.missing)
		conn, err := device.ListenPacket(t.Context(), M.ParseSocksaddrHostPort(test.same, 53))
		require.NoError(t, err)
		require.NoError(t, conn.Close())
	}
}
