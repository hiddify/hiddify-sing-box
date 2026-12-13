package warpscan

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// The opener hook of the HTTP/3 probe sends on the probe's own socket, to the endpoint, before
// the QUIC handshake; its error is the probe's.
func TestH_MASQUEProbeOpenerHook(t *testing.T) {
	endpoint, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer endpoint.Close()
	target := netip.MustParseAddrPort(endpoint.LocalAddr().String())
	opened := errors.New("opened")
	probe := MASQUEProbeWithOpener(N.SystemDialer, hClientConfig("h3"), false, func(ctx context.Context, conn net.PacketConn, destination *net.UDPAddr) (net.PacketConn, error) {
		require.Equal(t, target, destination.AddrPort())
		_, err := conn.WriteTo([]byte("opener"), destination)
		require.NoError(t, err)
		return nil, opened
	})
	_, err = probe(context.Background(), target)
	require.ErrorIs(t, err, opened)
	buffer := make([]byte, 64)
	require.NoError(t, endpoint.SetReadDeadline(time.Now().Add(time.Second)))
	n, _, err := endpoint.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, "opener", string(buffer[:n]), "the opener goes first")
}
