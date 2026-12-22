//go:build with_gvisor

package masque

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hEchoH2Server accepts CONNECT-IP over HTTP/2 and sends back every capsule it gets.
func hEchoH2Server(t *testing.T) *net.TCPAddr {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		controller := http.NewResponseController(w)
		w.WriteHeader(http.StatusOK)
		_ = controller.Flush()
		buffer := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buffer)
			if n > 0 {
				_, _ = w.Write(buffer[:n])
				_ = controller.Flush()
			}
			if err != nil {
				return
			}
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().(*net.TCPAddr)
}

// hStallDialer makes connections whose writes block, once stalled, until they are closed: a
// network that went away with the socket's send buffer full.
type hStallDialer struct {
	N.Dialer
	stalled chan struct{}
	access  sync.Mutex
	conns   []*hStallConn
}

func (d *hStallDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := N.SystemDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	stall := &hStallConn{Conn: conn, stalled: d.stalled, closed: make(chan struct{}), blocked: make(chan struct{})}
	d.access.Lock()
	d.conns = append(d.conns, stall)
	d.access.Unlock()
	return stall, nil
}

type hStallConn struct {
	net.Conn
	stalled     chan struct{}
	closed      chan struct{}
	blocked     chan struct{}
	closeOnce   sync.Once
	blockedOnce sync.Once
}

func (c *hStallConn) Write(p []byte) (int, error) {
	select {
	case <-c.stalled:
		c.blockedOnce.Do(func() { close(c.blocked) })
		<-c.closed
		return 0, net.ErrClosed
	default:
		return c.Conn.Write(p)
	}
}

func (c *hStallConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// Closing an HTTP/2 tunnel whose connection is stuck in a write ends at once and closes the TCP
// connection. The stuck write holds the locks of the HTTP/2 connection, which closing the stream
// waited for: a stop took 21 s, until TCP gave up (hiddify-app#2926).
func TestH_HTTP2CloseWhileWriteIsStuck(t *testing.T) {
	dialer := &hStallDialer{Dialer: N.SystemDialer, stalled: make(chan struct{})}
	_, _, ipConn, _, err := ConnectTunnel(t.Context(), dialer, hClientTLS(t), DefaultQuicConfig(0, 0), DefaultConnectURI, hEchoH2Server(t), true)
	require.NoError(t, err)
	go func() {
		buffer := make([]byte, 2048)
		for {
			if _, readErr := ipConn.ReadPacket(buffer, true); readErr != nil {
				return
			}
		}
	}()
	close(dialer.stalled)
	go ipConn.WritePacket(hIPv4Packet())
	require.Len(t, dialer.conns, 1)
	select {
	case <-dialer.conns[0].blocked:
	case <-time.After(5 * time.Second):
		t.Fatal("no write got stuck")
	}
	done := make(chan struct{})
	go func() {
		ipConn.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		dialer.conns[0].Close()
		t.Fatal("close waited for the stuck write")
	}
	select {
	case <-dialer.conns[0].closed:
	case <-time.After(time.Second):
		t.Fatal("the TCP connection was left open")
	}
}

// The context of a connect ends when the connect does (connectAuto cancels it once a leg won):
// the tunnel it made goes on.
func TestH_HTTP2OutlivesConnectContext(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	_, _, ipConn, _, err := ConnectTunnel(ctx, N.SystemDialer, hClientTLS(t), DefaultQuicConfig(0, 0), DefaultConnectURI, hEchoH2Server(t), true)
	require.NoError(t, err)
	defer ipConn.Close()
	cancel()
	time.Sleep(50 * time.Millisecond)
	packet := hIPv4Packet()
	received := make(chan error, 1)
	go func() {
		buffer := make([]byte, 2048)
		n, readErr := ipConn.ReadPacket(buffer, true)
		if readErr == nil && n != len(packet) {
			readErr = io.ErrShortBuffer
		}
		received <- readErr
	}()
	_, err = ipConn.WritePacket(packet)
	require.NoError(t, err)
	select {
	case err = <-received:
		require.NoError(t, err)
	case <-time.After(3 * time.Second):
		t.Fatal("no packet came back")
	}
}

// hIPv4Packet is a UDP packet with a valid header checksum.
func hIPv4Packet() []byte {
	packet := make([]byte, 28)
	packet[0], packet[3], packet[8], packet[9] = 0x45, 28, 64, 17
	copy(packet[12:], []byte{172, 16, 0, 2})
	copy(packet[16:], []byte{1, 1, 1, 1})
	packet[25] = 8
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(packet[i])<<8 | uint32(packet[i+1])
	}
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	packet[10], packet[11] = byte(^sum>>8), byte(^sum)
	return packet
}
