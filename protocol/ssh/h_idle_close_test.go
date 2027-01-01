package ssh

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// A server that accepts and says nothing: the sleep of the device closes the idle connections of every proxy, one after
// another, and waited for this handshake to fail.
func TestH_SSHIdleCloseDoesNotWaitForAHandshake(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			accepted <- conn
		}
	}()
	created, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().NewLogger("ssh"), "s", option.SSHOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: uint16(listener.Addr().(*net.TCPAddr).Port)},
	})
	require.NoError(t, err)
	out := created.(*Outbound)
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().NewLogger("ssh"))
	require.NoError(t, out.Start(adapter.StartStateInitialize, scope))
	ctx, cancel := context.WithCancel(context.Background())
	failed := make(chan error, 1)
	go func() {
		_, err := out.connect(ctx, true)
		failed <- err
	}()
	conn := <-accepted
	defer conn.Close()
	start := time.Now()
	out.CloseIdleConnections()
	out.SetKeepIdleConnections(true)
	require.NoError(t, scope.Close())
	require.Less(t, time.Since(start), time.Second)
	cancel()
	require.Error(t, <-failed)
}
