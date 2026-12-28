package mendlink

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type hLossy struct {
	net.PacketConn
	percent int64
}

func (l *hLossy) WriteTo(p []byte, to net.Addr) (int, error) {
	if n, _ := rand.Int(rand.Reader, big.NewInt(100)); n.Int64() < l.percent {
		return len(p), nil
	}
	return l.PacketConn.WriteTo(p, to)
}

func hEcho(t *testing.T, conn net.Conn) {
	defer conn.Close()
	content := make([]byte, 1<<20)
	_, _ = rand.Read(content)
	go func() {
		_, _ = conn.Write(content)
		_ = conn.(interface{ CloseWrite() error }).CloseWrite()
	}()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	back, err := io.ReadAll(conn)
	require.NoError(t, err)
	require.True(t, bytes.Equal(content, back))
}

func hServe(t *testing.T, percent int64, password string) (tcp net.Listener, udp net.PacketConn, server *Server) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	packets, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	server, err = NewServer(&hLossy{packets, percent}, password)
	require.NoError(t, err)
	merged := server.Listener(listener)
	t.Cleanup(func() { merged.Close() })
	go func() {
		for {
			conn, err := merged.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(conn, conn)
				conn.Close()
			}()
		}
	}()
	return merged, packets, server
}

func hClient(t *testing.T, tcp net.Listener, udp net.PacketConn, percent int64, password string) *Client {
	client := NewClient(t.Context(), password)
	client.Packets = func(context.Context) (net.PacketConn, net.Addr, error) {
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		return &hLossy{conn, percent}, udp.LocalAddr(), err
	}
	client.TCP = func(ctx context.Context) (net.Conn, error) {
		return new(net.Dialer).DialContext(ctx, "tcp", tcp.Addr().String())
	}
	t.Cleanup(func() { client.Close() })
	return client
}

// A proxy's TCP connections go over UDP, whole, on a line that loses a tenth of the packets each way.
func TestH_ConnectionsAreMended(t *testing.T) {
	tcp, udp, _ := hServe(t, 10, "secret")
	client := hClient(t, tcp, udp, 10, "secret")
	for range 5 {
		conn, err := client.DialTCP(context.Background())
		require.NoError(t, err)
		require.IsType(t, &stream{}, conn)
		hEcho(t, conn)
	}
}

// Where UDP does not get through, or the server has another password or no mend, they go over TCP, without a wait after
// the first.
func TestH_WithoutUDPOverTCP(t *testing.T) {
	tcp, udp, _ := hServe(t, 0, "secret")
	for name, client := range map[string]*Client{"blocked": hClient(t, tcp, udp, 100, "secret"), "another password": hClient(t, tcp, udp, 0, "other")} {
		t.Run(name, func(t *testing.T) {
			conn, err := client.DialTCP(context.Background())
			require.NoError(t, err)
			require.IsType(t, &net.TCPConn{}, conn)
			hEcho(t, conn)
			require.Eventually(t, func() bool {
				client.access.Lock()
				defer client.access.Unlock()
				return !client.away.IsZero()
			}, 10*time.Second, 10*time.Millisecond)
			start := time.Now()
			conn, err = client.DialTCP(context.Background())
			require.NoError(t, err)
			conn.Close()
			require.Less(t, time.Since(start), headStart/2)
		})
	}
}

// The connections are made anew when the QUIC connection ended.
func TestH_ReconnectsAfterTheEnd(t *testing.T) {
	tcp, udp, _ := hServe(t, 0, "secret")
	client := hClient(t, tcp, udp, 0, "secret")
	conn, err := client.DialTCP(context.Background())
	require.NoError(t, err)
	hEcho(t, conn)
	require.NoError(t, client.Close())
	conn, err = client.DialTCP(context.Background())
	require.NoError(t, err)
	require.IsType(t, &stream{}, conn)
	hEcho(t, conn)
}
