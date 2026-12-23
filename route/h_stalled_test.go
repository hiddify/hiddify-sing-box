package route

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func hPair(t *testing.T) (net.Conn, net.Conn) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	client, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	server, err := listener.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, server
}

// hOpenDownload opens a connection through the manager; the destination plays server.
func hOpenDownload(t *testing.T, ctx context.Context, manager *ConnectionManager, server func(net.Conn)) (app net.Conn, closed chan struct{}) {
	app, core := hPair(t)
	closed = make(chan struct{})
	metadata := adapter.InboundContext{Network: N.NetworkTCP, Destination: M.ParseSocksaddr("site.example:443")}
	go manager.NewConnection(ctx, &hDialOutbound{server: server}, core, metadata, func(error) { close(closed) })
	_, err := app.Write([]byte("hello"))
	require.NoError(t, err)
	return
}

func hEndless(remote net.Conn) {
	defer remote.Close()
	io.ReadFull(remote, make([]byte, 5))
	data := make([]byte, 64<<10)
	for {
		if _, err := remote.Write(data); err != nil {
			return
		}
	}
}

// Only connections whose app takes nothing are closed, the longest stalled half first, with a
// reset. One that is idle, or read, stays.
func TestH_CloseStalledConnections(t *testing.T) {
	ctx, manager, _ := hDialManager(t)
	manager.WatchStalledConnections()

	idle, idleClosed := hOpenDownload(t, ctx, manager, hServerAnswers)
	reading, readingClosed := hOpenDownload(t, ctx, manager, hEndless)
	go io.Copy(io.Discard, reading)
	first, firstClosed := hOpenDownload(t, ctx, manager, hEndless)
	time.Sleep(500 * time.Millisecond)
	_, secondClosed := hOpenDownload(t, ctx, manager, hEndless)
	time.Sleep(700 * time.Millisecond)

	isClosed := func(c chan struct{}) bool {
		select {
		case <-c:
			return true
		case <-time.After(300 * time.Millisecond):
			return false
		}
	}
	require.Zero(t, manager.CloseStalledConnections(time.Minute), "none stalled that long")
	require.Equal(t, 1, manager.CloseStalledConnections(200*time.Millisecond))
	require.True(t, isClosed(firstClosed))
	require.False(t, isClosed(secondClosed))
	_, err := io.Copy(io.Discard, first)
	require.Error(t, err, "the app must not take it for the end of the download")

	require.Equal(t, 1, manager.CloseStalledConnections(200*time.Millisecond))
	require.True(t, isClosed(secondClosed))
	require.Zero(t, manager.CloseStalledConnections(200*time.Millisecond))
	require.False(t, isClosed(idleClosed))
	require.False(t, isClosed(readingClosed))
	idle.SetReadDeadline(time.Now().Add(time.Second))
	answer := make([]byte, 5)
	_, err = io.ReadFull(idle, answer)
	require.NoError(t, err)
	require.Equal(t, "world", string(answer))
}

// Without the watch the copy is as it was, and nothing is closed.
func TestH_StalledNotWatched(t *testing.T) {
	ctx, manager, _ := hDialManager(t)
	_, closed := hOpenDownload(t, ctx, manager, hEndless)
	time.Sleep(300 * time.Millisecond)
	require.Zero(t, manager.CloseStalledConnections(0))
	select {
	case <-closed:
		t.Fatal("closed")
	default:
	}
}
