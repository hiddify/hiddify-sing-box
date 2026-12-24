package masque

import (
	"context"
	"net"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// An HTTP/3 connect of the tunnel gives the server a connection ID, as Cloudflare ends some
// connections without one, unless the option turns it off.
func TestH_ConnectionID(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		server, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		require.NoError(t, err)
		defer server.Close()
		tunnel := &Tunnel{options: TunnelOptions{
			Dialer:              N.SystemDialer,
			Endpoint:            server.LocalAddr(),
			TLSConfig:           hClientTLS(t),
			DisableConnectionID: disabled,
		}}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() {
			defer close(done)
			_, _, _ = tunnel.connectLeg(ctx, false)
		}()
		packet := make([]byte, 2048)
		require.NoError(t, server.SetReadDeadline(time.Now().Add(5*time.Second)))
		n, _, err := server.ReadFrom(packet)
		cancel()
		require.NoError(t, err)
		<-done
		require.GreaterOrEqual(t, n, 1200)
		sourceIDLength := int(packet[6+int(packet[5])]) // after the first byte, the version and the server's ID
		if disabled {
			require.Zero(t, sourceIDLength)
		} else {
			require.Equal(t, connectionIDLength, sourceIDLength)
		}
	}
}
