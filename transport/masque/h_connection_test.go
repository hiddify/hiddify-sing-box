//go:build with_gvisor

package masque

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/masque/connectip"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"github.com/stretchr/testify/require"
)

// hSilentServer is an HTTP/3 server that finishes the handshake and never answers CONNECT-IP;
// asked receives once for each request.
func hSilentServer(t *testing.T) (endpoint *net.UDPAddr, asked chan struct{}) {
	t.Helper()
	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	listener, err := quic.ListenEarly(udpConn, &tls.Config{
		Certificates: []tls.Certificate{hServerCertificate(t)},
		NextProtos:   []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	asked = make(chan struct{}, 16)
	server := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			asked <- struct{}{}
			<-r.Context().Done()
		}),
	}
	go server.ServeListener(listener)
	t.Cleanup(func() {
		server.Close()
		listener.Close()
		udpConn.Close()
	})
	return udpConn.LocalAddr().(*net.UDPAddr), asked
}

func hWithin(t *testing.T, limit time.Duration, what string, run func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		run()
	}()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatal(what, " did not end in ", limit)
	}
}

// A connect over HTTP/3 ends with its context while the server has not answered CONNECT-IP: it
// waited for QUIC's idle timeout, or for good.
func TestH_HTTP3ConnectEndsWithItsContext(t *testing.T) {
	endpoint, asked := hSilentServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		<-asked
		cancel()
	}()
	hWithin(t, 5*time.Second, "the connect", func() {
		_, _, _, _, err := ConnectTunnel(ctx, N.SystemDialer, hClientTLS(t), DefaultQuicConfig(5*time.Second, 0), DefaultConnectURI, endpoint, false)
		require.ErrorIs(t, err, context.Canceled)
	})
}

// Without anyone giving up, a server that does not answer fails the connect after answerTimeout.
func TestH_HTTP3ConnectAnswerTimeout(t *testing.T) {
	original := answerTimeout
	answerTimeout = 300 * time.Millisecond
	t.Cleanup(func() { answerTimeout = original })
	endpoint, _ := hSilentServer(t)
	hWithin(t, 5*time.Second, "the connect", func() {
		_, _, _, _, err := ConnectTunnel(context.Background(), N.SystemDialer, hClientTLS(t), DefaultQuicConfig(5*time.Second, 0), DefaultConnectURI, endpoint, false)
		require.ErrorContains(t, err, "no answer to CONNECT-IP")
	})
}

// A tunnel whose server does not answer closes at once.
func TestH_TunnelCloseWhileServerIsSilent(t *testing.T) {
	endpoint, asked := hSilentServer(t)
	tunnel, err := NewTunnel(context.Background(), log.NewNOPFactory().NewLogger("masque"), TunnelOptions{
		Dialer:             N.SystemDialer,
		Address:            []netip.Prefix{netip.MustParsePrefix("172.16.0.2/32")},
		Endpoint:           endpoint,
		TLSConfig:          hClientTLS(t),
		UDPKeepalivePeriod: 5 * time.Second,
	})
	require.NoError(t, err)
	require.NoError(t, tunnel.Start(true))
	<-asked
	hWithin(t, 2*time.Second, "the close", func() { require.NoError(t, tunnel.Close()) })
}

// hResetTunnel is a tunnel over HTTP/2 alone, whose connects legs scripts, with a long backoff.
func hResetTunnel(t *testing.T, legs *hLegs) *Tunnel {
	tunnel := hAutoTunnel(t, legs)
	tunnel.options.Mode = ModeHTTP2
	tunnel.options.ReconnectDelay = time.Minute
	return tunnel
}

type hConnected struct {
	conn *connection
	err  error
}

// hWaitConnection asks for the connection as a loop of the tunnel does.
func hWaitConnection(tunnel *Tunnel) chan hConnected {
	result := make(chan hConnected, 1)
	go func() {
		conn, err := tunnel.connection()
		result <- hConnected{conn, err}
	}()
	return result
}

func hConnection(t *testing.T, result chan hConnected) *connection {
	t.Helper()
	select {
	case connected := <-result:
		require.NoError(t, connected.err)
		return connected.conn
	case <-time.After(5 * time.Second):
		t.Fatal("the tunnel did not connect")
		return nil
	}
}

func (l *hLegs) count() int {
	l.access.Lock()
	defer l.access.Unlock()
	return len(l.calls)
}

// A network change ends the backoff: the tunnel connects at once, once, and keeps that connection.
// The reset waited for the backoff, up to a minute, and then closed the connection it had led to.
func TestH_ResetEndsBackoff(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{true: "fail"}}
	tunnel := hResetTunnel(t, legs)
	first, second := hWaitConnection(tunnel), hWaitConnection(tunnel) // the two loops
	require.Eventually(t, func() bool { return tunnel.LastError() != nil }, 5*time.Second, time.Millisecond)
	legs.set(true, "open")
	legs.reset()
	hWithin(t, time.Second, "the reset", tunnel.ResetConnection)
	conn := hConnection(t, first)
	require.Same(t, conn, hConnection(t, second), "the loops share one connection")
	require.Equal(t, 1, legs.count())
	require.True(t, tunnel.IsConnected())
	require.NoError(t, tunnel.LastError())
	time.Sleep(100 * time.Millisecond)
	require.Same(t, conn, hConnection(t, hWaitConnection(tunnel)), "the reset closed a connection newer than itself")
}

// A network change during a connect gives that one up, without charging the endpoint, and starts one
// new connect.
func TestH_ResetReplacesConnect(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{true: "stall"}}
	tunnel := hResetTunnel(t, legs)
	waiting := hWaitConnection(tunnel)
	require.Eventually(t, func() bool { return legs.count() == 1 }, 5*time.Second, time.Millisecond)
	legs.set(true, "open")
	hWithin(t, time.Second, "the reset", tunnel.ResetConnection)
	conn := hConnection(t, waiting)
	require.Equal(t, 2, legs.count())
	require.Zero(t, tunnel.failures[true])
	require.NoError(t, tunnel.LastError())

	// a reset of the connection in use leads to another one
	tunnel.ResetConnection()
	require.False(t, tunnel.IsConnected())
	require.NotSame(t, conn, hConnection(t, hWaitConnection(tunnel)))
	require.Equal(t, 3, legs.count())
}

// A connect given up that succeeds all the same is closed, and does not take the place of the one
// that replaced it.
func TestH_GivenUpConnectIsNotUsed(t *testing.T) {
	tunnel := hResetTunnel(t, &hLegs{behavior: map[bool]string{}})
	var (
		access  sync.Mutex
		calls   int
		conns   []*hClosedConn
		release = make(chan struct{})
	)
	connectTunnel = func(context.Context, N.Dialer, aTLS.Config, *quic.Config, string, net.Addr, bool) (net.PacketConn, *http3.Transport, *connectip.Conn, *http.Response, error) {
		access.Lock()
		calls++
		first := calls == 1
		conn := &hClosedConn{closed: make(chan struct{})}
		conns = append(conns, conn)
		access.Unlock()
		if first {
			<-release // it does not see its context end
		}
		return conn, nil, nil, &http.Response{StatusCode: http.StatusOK}, nil
	}
	waiting := hWaitConnection(tunnel)
	require.Eventually(t, func() bool { access.Lock(); defer access.Unlock(); return calls == 1 }, 5*time.Second, time.Millisecond)
	tunnel.ResetConnection()
	conn := hConnection(t, waiting)
	require.Same(t, conns[1], conn.udpConn, "the new connect does not wait for the one given up")
	close(release)
	select {
	case <-conns[0].closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the late connection was left open")
	}
	require.Same(t, conn, hConnection(t, hWaitConnection(tunnel)))
}

type hClosedConn struct {
	net.PacketConn
	closed chan struct{}
	once   sync.Once
}

func (c *hClosedConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return nil
}

// Nothing connects once the tunnel is closed.
func TestH_NoConnectAfterClose(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{true: "open"}}
	tunnel := hResetTunnel(t, legs)
	ctx, cancel := context.WithCancel(context.Background())
	tunnel.ctx = ctx
	cancel()
	_, err := tunnel.connection()
	require.True(t, errors.Is(err, context.Canceled))
	require.Zero(t, legs.count())
}
