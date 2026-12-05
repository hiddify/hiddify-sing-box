package juicity

import (
	"bytes"
	"context"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type hUnderlayHandler struct {
	sessions chan N.PacketConn
}

func (h *hUnderlayHandler) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
}

func (h *hUnderlayHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	h.sessions <- conn
}

type hNopLogger struct{}

func (hNopLogger) Debug(args ...any) {}

func hUnderlayServer(t *testing.T, ttl time.Duration) (*underlayServer, *hUnderlayHandler, net.PacketConn) {
	t.Helper()
	serverConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	clientConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() {
		serverConn.Close()
		clientConn.Close()
	})
	handler := &hUnderlayHandler{sessions: make(chan N.PacketConn, 4)}
	server := newUnderlayServer(context.Background(), hNopLogger{}, handler, ttl)
	server.rawConn = serverConn
	t.Cleanup(func() { server.Close() })
	return server, handler, clientConn
}

func hUnderlayAuth(t *testing.T, destination string) *underlayAuth {
	t.Helper()
	auth := &underlayAuth{key: bytes.Repeat([]byte{7}, underlayKeyLen), destination: M.ParseSocksaddr(destination), ctx: context.Background()}
	copy(auth.salt[:], newUnderlaySalt())
	record, err := auth.encode()
	require.NoError(t, err)
	decoded, err := readUnderlayAuth(bytes.NewReader(record))
	require.NoError(t, err)
	require.Equal(t, auth.salt, decoded.salt)
	require.Equal(t, auth.key, decoded.key)
	require.Equal(t, auth.destination, decoded.destination)
	return auth
}

// A session as the reference client opens it: its first datagram, with the announced salt,
// carries a payload, and comes before the key does. Answers go back sealed to the source.
func TestH_UnderlayServerFirstDatagramBeforeKey(t *testing.T) {
	server, handler, clientConn := hUnderlayServer(t, 5*time.Second)
	auth := hUnderlayAuth(t, "1.2.3.4:53")
	first, err := underlaySeal(auth.key, auth.salt[:], []byte("first"))
	require.NoError(t, err)
	second, err := underlaySeal(auth.key, newUnderlaySalt(), []byte("second"))
	require.NoError(t, err)
	require.True(t, server.intercept(first, clientConn.LocalAddr()))
	require.True(t, server.intercept(second, clientConn.LocalAddr()))
	time.Sleep(50 * time.Millisecond)
	server.store(auth)
	var session N.PacketConn
	select {
	case session = <-handler.sessions:
	case <-time.After(5 * time.Second):
		t.Fatal("no session")
	}
	for _, expected := range []string{"first", "second"} {
		buffer := buf.New()
		destination, err := session.ReadPacket(buffer)
		require.NoError(t, err)
		require.Equal(t, auth.destination, destination)
		require.Equal(t, expected, string(buffer.Bytes()))
		buffer.Release()
	}
	require.NoError(t, session.WritePacket(buf.As([]byte("answer")).ToOwned(), auth.destination))
	clientConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	reply := make([]byte, 2048)
	n, _, err := clientConn.ReadFrom(reply)
	require.NoError(t, err)
	require.True(t, IsUnderlayPacket(reply[:n]))
	payload, err := underlayOpen(auth.key, reply[:n])
	require.NoError(t, err)
	require.Equal(t, "answer", string(payload))
	session.Close()
	require.Empty(t, server.sessions)
}

// A datagram whose salt was never announced opens nothing, and its session is dropped after ttl;
// QUIC datagrams pass.
func TestH_UnderlayServerUnknownSalt(t *testing.T) {
	server, handler, clientConn := hUnderlayServer(t, 100*time.Millisecond)
	auth := hUnderlayAuth(t, "1.2.3.4:53")
	packet, err := underlaySeal(auth.key, auth.salt[:], []byte("x"))
	require.NoError(t, err)
	require.True(t, server.intercept(packet, clientConn.LocalAddr()))
	require.False(t, server.intercept([]byte{0xc0, 1, 2, 3}, clientConn.LocalAddr()))
	require.Eventually(t, func() bool {
		server.access.Lock()
		defer server.access.Unlock()
		return len(server.sessions) == 0 && len(server.pending) == 0
	}, 5*time.Second, 10*time.Millisecond)
	require.Empty(t, handler.sessions)
	// A key announced once opens one session only.
	server.store(auth)
	require.NotNil(t, server.take(auth.salt))
	require.Nil(t, server.take(auth.salt))
}
