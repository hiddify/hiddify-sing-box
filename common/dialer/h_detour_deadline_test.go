package dialer

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hNoDeadlineConn is a proxy's UDP connection over a stream that has no read deadline (VLESS or
// VMess XUDP over WebSocket, gRPC, ...): a read ends only with a packet or a close.
type hNoDeadlineConn struct {
	net.PacketConn
	closed chan struct{}
}

func (c *hNoDeadlineConn) ReadFrom([]byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}
func (c *hNoDeadlineConn) Read(p []byte) (n int, err error) {
	n, _, err = c.ReadFrom(p)
	return
}
func (c *hNoDeadlineConn) Write(p []byte) (int, error)               { return len(p), nil }
func (c *hNoDeadlineConn) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (c *hNoDeadlineConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 443}
}
func (c *hNoDeadlineConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (c *hNoDeadlineConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (c *hNoDeadlineConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }
func (c *hNoDeadlineConn) NeedAdditionalReadDeadline() bool { return true }

type hNoDeadlineOutbound struct {
	adapter.Outbound
	conn *hNoDeadlineConn
}

func (o *hNoDeadlineOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return o.conn, nil
}

func (o *hNoDeadlineOutbound) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return o.conn, nil
}

// A cancelled QUIC dial through a detour ends, whatever the detour's packets travel over:
// quic-go stops its reading with a read deadline and waits until the read returns, which hung
// for good over a proxy without one (hiddify-app#2951, for every QUIC protocol but MASQUE).
func TestH_DetourUDPHasReadDeadline(t *testing.T) {
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	conn := &hNoDeadlineConn{PacketConn: socket, closed: make(chan struct{})}
	defer close(conn.closed)
	manager := &hFakeOutboundManager{byTag: map[string]adapter.Outbound{"proxy": &hNoDeadlineOutbound{conn: conn}}}
	detour := NewDetour(manager, "proxy", false)
	destination := M.ParseSocksaddrHostPort("192.0.2.1", 443)
	dials := map[string]func(ctx context.Context) error{
		"DialContext": func(ctx context.Context) error {
			udpConn, dialErr := detour.DialContext(ctx, N.NetworkUDP, destination)
			require.NoError(t, dialErr)
			_, dialErr = quic.Dial(ctx, quic.WrapConnected(udpConn), udpConn.RemoteAddr(), &tls.Config{ServerName: "example.com", NextProtos: []string{"h3"}}, nil)
			return dialErr
		},
		"ListenPacket": func(ctx context.Context) error {
			packetConn, dialErr := detour.ListenPacket(ctx, destination)
			require.NoError(t, dialErr)
			_, dialErr = quic.Dial(ctx, packetConn, destination.UDPAddr(), &tls.Config{ServerName: "example.com", NextProtos: []string{"h3"}}, nil)
			return dialErr
		},
	}
	for name, dial := range dials {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
			defer cancel()
			done := make(chan error, 1)
			go func() { done <- dial(ctx) }()
			select {
			case dialErr := <-done:
				require.ErrorIs(t, dialErr, context.DeadlineExceeded)
			case <-time.After(3 * time.Second):
				t.Fatal("the cancelled dial never returned")
			}
		})
	}
}
