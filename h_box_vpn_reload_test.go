//go:build with_openvpn && with_ikev2 && with_sstp && with_masque && with_quic && with_utls

package box_test

import (
	"context"
	"fmt"
	"net"
	"testing"

	box "github.com/sagernet/sing-box"

	"github.com/stretchr/testify/require"
)

// Another option than the users replaces the server, which then has the port that the old one had.
func TestH_HotReloadReplacesAVPNServer(t *testing.T) {
	for _, protocol := range append(hLiveVPNProtocols(t), hLiveProtocolOf(t, "openvpn tcp")) {
		t.Run(protocol.name, func(t *testing.T) {
			t.Parallel()
			server := hStartLiveServer(t, protocol, hAnna)
			echo := hEchoTCP(t)
			_, err := hDialTCP(server.client(hAnna), echo)
			require.NoError(t, err)
			reload := func(more hObject) (box.HotReloadResult, error) {
				server.protocol = hWithServer(protocol, more)
				options := hParseOptions(t, server.ctx, server.config(hAnna, hBen))
				return server.box.HotReloadWithResult(context.Background(), &options)
			}
			result, err := reload(hObject{"udp_timeout": "5s"})
			require.NoError(t, err)
			require.Empty(t, result.Users)
			require.Equal(t, []string{"in"}, result.Outbounds.Replaced)
			_, err = hDialTCP(server.client(hBen), echo)
			require.NoError(t, err, "nobody gets into the new one")

			// with another tag it is another one, and the port is the same
			result, err = reload(hObject{"tag": "another"})
			require.NoError(t, err)
			require.Equal(t, []string{"in"}, result.Outbounds.Removed)
			_, err = hDialTCP(server.client(hBen), echo)
			require.NoError(t, err, "nobody gets into the one with another tag")

			// a port that somebody else has
			taken, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			defer taken.Close()
			port := taken.Addr().(*net.TCPAddr).Port
			takenUDP, err := net.ListenPacket("udp", fmt.Sprint("127.0.0.1:", port))
			require.NoError(t, err)
			defer takenUDP.Close()
			server.port = port
			_, err = reload(nil)
			require.ErrorContains(t, err, "address already in use")
			_, err = reload(nil)
			require.ErrorContains(t, err, "restart")
		})
	}
}

// What cannot be made of its options is told too. It is no error: after a restart it would be the same.
func TestH_HotReloadTellsWhatIsInvalid(t *testing.T) {
	server := hStartLiveServer(t, hVPNOf(t, "sstp"), hAnna)
	server.protocol = hWithServer(server.protocol, hObject{"tls": hObject{"enabled": true, "certificate": []string{"x"}, "key": []string{"x"}}})
	result := server.update(hAnna)
	require.Len(t, result.Invalid, 1)
	require.ErrorContains(t, result.Invalid[0], "sstp-server[in]")
}
