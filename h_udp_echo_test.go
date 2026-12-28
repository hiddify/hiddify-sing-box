package box_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

// hShadowQUICUDPEcho is hUDPEchoThroughSOCKS with the packet sizes given.
func hShadowQUICUDPEcho(t *testing.T, proxyPort int, sizes []int, echoAddresses ...string) {
	t.Helper()
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(proxyPort)), socks.Version5, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := client.ListenPacket(ctx, M.ParseSocksaddr(echoAddresses[0]))
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	reply := make([]byte, 65535)
	for _, echoAddress := range echoAddresses {
		destination := M.ParseSocksaddr(echoAddress)
		for _, size := range sizes {
			payload := bytes.Repeat([]byte{byte(size)}, size)
			_, err = conn.WriteTo(payload, destination)
			require.NoError(t, err)
			n, from, err := conn.ReadFrom(reply)
			require.NoError(t, err, "size %d to %s", size, echoAddress)
			require.Equal(t, payload, reply[:n])
			require.Equal(t, destination.AddrPort(), M.SocksaddrFromNet(from).Unwrap().AddrPort())
		}
	}
}
