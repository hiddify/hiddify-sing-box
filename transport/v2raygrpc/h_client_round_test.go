package v2raygrpc

import (
	"context"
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

type echoHandler struct{}

func (echoHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	io.Copy(conn, conn)
	conn.Close()
	onClose(nil)
}

func echoServer(t *testing.T) M.Socksaddr {
	t.Helper()
	server, err := NewServer(context.Background(), log.NewNOPFactory().Logger(), option.V2RayGRPCOptions{ServiceName: "tun"}, nil, echoHandler{})
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	go server.Serve(listener)
	t.Cleanup(func() { server.Close() })
	return M.SocksaddrFromNet(listener.Addr())
}

func echoOnce(t *testing.T, client interface {
	DialContext(context.Context) (net.Conn, error)
}) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx)
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, err = conn.Write([]byte("ping"))
	require.NoError(t, err)
	buf := make([]byte, 4)
	_, err = io.ReadFull(conn, buf)
	require.NoError(t, err)
	require.Equal(t, "ping", string(buf))
}

// VLESS, VMess and Trojan close their transport on every network change and go on dialing through
// it. Close cancelled the client's own context, so every dial after it failed until the core
// restarted (hiddify-app#2890).
func TestH_GRPCDialsAgainAfterClose(t *testing.T) {
	client, err := NewClient(context.Background(), N.SystemDialer, echoServer(t), option.V2RayGRPCOptions{ServiceName: "tun"}, nil)
	require.NoError(t, err)
	defer client.Close()
	echoOnce(t, client)
	for range 3 {
		require.NoError(t, client.Close())
		echoOnce(t, client)
	}
}
