//go:build with_kcp

package v2raykcp

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type hAnswerHandler []byte

func (h hAnswerHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	conn.Read(make([]byte, 1))
	conn.Write(h)
	conn.Close()
}

// An answer that ends with the end of the connection is over when all of it has come, and none of it is lost.
func TestH_KCPServerCloses(t *testing.T) {
	for _, size := range []int{0, 5, 1 << 20} {
		answer := make([]byte, size)
		rand.Read(answer)
		server, err := NewServer(t.Context(), log.NewNOPFactory().Logger(), option.V2RayKCPOptions{UplinkCapacity: 50, DownlinkCapacity: 50}, nil, hAnswerHandler(answer))
		require.NoError(t, err)
		listener, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		require.NoError(t, server.ServePacket(listener))
		t.Cleanup(func() { server.Close() })
		client, err := NewClient(t.Context(), N.SystemDialer, M.SocksaddrFromNet(listener.LocalAddr()), option.V2RayKCPOptions{UplinkCapacity: 50, DownlinkCapacity: 50}, nil)
		require.NoError(t, err)
		conn, err := client.DialContext(t.Context())
		require.NoError(t, err)
		_, err = conn.Write([]byte("x"))
		require.NoError(t, err)
		got := make([]byte, size)
		_, err = io.ReadFull(conn, got)
		require.NoError(t, err)
		require.True(t, bytes.Equal(answer, got))
		started := time.Now()
		n, err := conn.Read(make([]byte, 1))
		require.ErrorIs(t, err, io.EOF)
		require.Zero(t, n)
		// half of the 5 seconds between two pings, which it waited for at the least
		require.Less(t, time.Since(started), 2500*time.Millisecond, "size %d", size)
		conn.Close()
	}
}

// A packet has to fit the buffer it is written into: with a larger mtu the first write ended the process.
func TestH_KCPLargeMTU(t *testing.T) {
	_, err := newConfig(option.V2RayKCPOptions{MTU: 9000, MaxSendingWindow: 1 << 20})
	require.ErrorContains(t, err, "at most 8192")
	options := option.V2RayKCPOptions{MTU: 8192, MaxSendingWindow: 1 << 20}
	client, err := NewClient(t.Context(), N.SystemDialer, hStartServer(t, options), options, nil)
	require.NoError(t, err)
	require.NoError(t, hEcho(client, 64<<10))
}
