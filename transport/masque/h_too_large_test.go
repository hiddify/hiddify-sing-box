//go:build with_gvisor

package masque

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// An upload goes through a connection whose QUIC packets have no room for a packet of the tunnel's
// MTU, as with udp_initial_packet_size, or before path MTU discovery has found a larger one.
func TestH_UploadThroughSmallQUICPackets(t *testing.T) {
	tunnel := hInternetTunnel(t, hNewInternet(t), func(options *TunnelOptions) { options.UDPInitialPacketSize = 1242 })
	require.NoError(t, tunnel.Start(true))
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return tunnel.DialContext(ctx, network, M.ParseSocksaddr(address))
		},
	}}
	response, err := client.Post("http://192.0.2.1/10", "application/octet-stream", bytes.NewReader(make([]byte, 100000)))
	require.NoError(t, err)
	defer response.Body.Close()
	require.Equal(t, http.StatusOK, response.StatusCode)
}
