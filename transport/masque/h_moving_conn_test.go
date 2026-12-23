package masque

import (
	"net"
	"os"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func hUDP(t *testing.T) *net.UDPConn {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	return conn
}

func hReadString(t *testing.T, conn net.PacketConn) string {
	t.Helper()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(2*time.Second)))
	buffer := make([]byte, 1500)
	n, _, err := conn.ReadFrom(buffer)
	require.NoError(t, err)
	return string(buffer[:n])
}

// Packets leave through the socket tried last and are read from it and the detour; the first
// packet of the QUIC connection answers it, an answer to the opener does not; once adopted, the
// detour is closed and nothing that came in between is lost.
func TestH_MovingConn(t *testing.T) {
	server, detour, first, second := hUDP(t), hUDP(t), hUDP(t), hUDP(t)
	conn := newMovingConn(detour)
	defer conn.Close()
	send := func(to net.PacketConn, packet string) {
		_, err := server.WriteTo([]byte(packet), to.LocalAddr())
		require.NoError(t, err)
	}
	sentFrom := func() string {
		_, err := conn.WriteTo([]byte("x"), server.LocalAddr())
		require.NoError(t, err)
		require.NoError(t, server.SetReadDeadline(time.Now().Add(2*time.Second)))
		_, source, err := server.ReadFrom(make([]byte, 16))
		require.NoError(t, err)
		return source.String()
	}
	require.Equal(t, detour.LocalAddr().String(), sentFrom())
	send(detour, "@handshake")
	require.Equal(t, "@handshake", hReadString(t, conn))

	_, err := conn.try(first)
	require.NoError(t, err)
	require.Equal(t, first.LocalAddr().String(), sentFrom())
	socket, err := conn.try(second)
	require.NoError(t, err)
	_, err = first.WriteTo([]byte("x"), server.LocalAddr())
	require.ErrorIs(t, err, net.ErrClosed, "the socket that did not answer stays open")
	require.Equal(t, second.LocalAddr().String(), sentFrom())
	require.Equal(t, second.LocalAddr(), conn.LocalAddr())

	send(second, "\x01\x01stun answer")
	require.Equal(t, "\x01\x01stun answer", hReadString(t, conn))
	send(detour, "@late")
	require.Equal(t, "@late", hReadString(t, conn))
	select {
	case <-socket.answered:
		t.Fatal("an answer to the opener is not the server's")
	default:
	}
	send(second, "@one")
	select {
	case <-socket.answered:
	case <-time.After(2 * time.Second):
		t.Fatal("the server's packet did not answer the socket")
	}
	conn.adopt()
	_, err = detour.WriteTo([]byte("x"), server.LocalAddr())
	require.ErrorIs(t, err, net.ErrClosed)
	for _, packet := range []string{"@two", "@three", "@four"} {
		send(second, packet)
	}
	for _, packet := range []string{"@one", "@two", "@three", "@four"} {
		require.Equal(t, packet, hReadString(t, conn))
	}
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(30*time.Millisecond)))
	_, _, err = conn.ReadFrom(make([]byte, 16))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}

// A detour that fails during the handshake ends the connection; one that goes away during the move
// does not. Closing ends a waiting read, and a move after it fails.
func TestH_MovingConnFailures(t *testing.T) {
	detour := hUDP(t)
	conn := newMovingConn(detour)
	detour.Close()
	_, _, err := conn.ReadFrom(make([]byte, 16))
	require.ErrorIs(t, err, net.ErrClosed)
	conn.Close()

	server, detour, socket := hUDP(t), hUDP(t), hUDP(t)
	conn = newMovingConn(detour)
	_, err = conn.try(socket)
	require.NoError(t, err)
	detour.Close()
	_, err = server.WriteTo([]byte("@still"), socket.LocalAddr())
	require.NoError(t, err)
	require.Equal(t, "@still", hReadString(t, conn))

	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	read := make(chan error, 1)
	go func() {
		_, _, err := conn.ReadFrom(make([]byte, 16))
		read <- err
	}()
	time.Sleep(20 * time.Millisecond)
	require.NoError(t, conn.Close())
	select {
	case err = <-read:
		require.ErrorIs(t, err, net.ErrClosed)
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not end the read")
	}
	late := hUDP(t)
	_, err = conn.try(late)
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = late.WriteTo([]byte("x"), server.LocalAddr())
	require.ErrorIs(t, err, net.ErrClosed)
}
