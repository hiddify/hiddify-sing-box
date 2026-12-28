package mendlink

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A shared connection that was made and ended before the one that waited for it looked is an error, not a panic.
func TestH_EndedBeforeItWasUsed(t *testing.T) {
	client := NewClient(t.Context(), "secret")
	made := make(chan struct{})
	close(made)
	client.dialing = made
	_, _, err := client.connect(t.Context())
	require.ErrorIs(t, err, net.ErrClosed)
}

func hShared(client *Client) *link {
	client.access.Lock()
	defer client.access.Unlock()
	return client.conn
}

// The shared connection, with its UDP socket, goes when no stream has used it for a while, and not under a stream.
func TestH_IdleConnectionEnds(t *testing.T) {
	timeout := idleTimeout
	defer func() { idleTimeout = timeout }()
	idleTimeout = 100 * time.Millisecond
	tcp, udp, _ := hServe(t, 0, "secret")
	client := hClient(t, tcp, udp, 0, "secret")
	sockets := make(chan net.PacketConn, 1)
	open := client.Packets
	client.Packets = func(ctx context.Context) (net.PacketConn, net.Addr, error) {
		conn, addr, err := open(ctx)
		sockets <- conn
		return conn, addr, err
	}
	first, err := client.DialTCP(t.Context())
	require.NoError(t, err)
	second, err := client.DialTCP(t.Context())
	require.NoError(t, err)
	require.IsType(t, &stream{}, first)
	shared := hShared(client)
	hEcho(t, first)
	first.Close() // twice: counted once
	time.Sleep(3 * idleTimeout)
	require.NoError(t, shared.Context().Err(), "ended under a stream")
	hEcho(t, second)
	select {
	case <-shared.Context().Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the idle connection stays")
	}
	socket := <-sockets
	require.Eventually(t, func() bool {
		_, err := socket.WriteTo([]byte{0}, udp.LocalAddr())
		return err != nil
	}, 10*time.Second, 10*time.Millisecond, "its socket stays")

	third, err := client.DialTCP(t.Context())
	require.NoError(t, err)
	hEcho(t, third)
	require.NotSame(t, shared, hShared(client))
}

// It ends with the box, whatever uses it.
func TestH_EndsWithTheBox(t *testing.T) {
	tcp, udp, _ := hServe(t, 0, "secret")
	client := hClient(t, tcp, udp, 0, "secret")
	box, cancel := context.WithCancel(t.Context())
	client.ctx = box
	conn, err := client.DialTCP(t.Context())
	require.NoError(t, err)
	defer conn.Close()
	shared := hShared(client)
	cancel()
	select {
	case <-shared.Context().Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the connection stays")
	}
}
