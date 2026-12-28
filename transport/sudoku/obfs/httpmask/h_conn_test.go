package httpmask

import (
	"context"
	stdtls "crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

type hFailingTLS struct{ tls.Config }

func (hFailingTLS) Client(net.Conn) (tls.Conn, error) { return nil, errors.New("wrong key") }

// A TLS setup that fails (REALITY with a wrong key) is an error of the dial. It ended the app.
func TestH_WebSocketTLSFailure(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	_, err := DialTunnel(t.Context(), "example.com:443", TunnelDialOptions{
		Mode:        "ws",
		TLSConfig:   hFailingTLS{},
		DialContext: func(context.Context, string, string) (net.Conn, error) { return near, nil },
	})
	require.ErrorContains(t, err, "wrong key")
	far.SetReadDeadline(time.Now().Add(time.Second))
	_, err = far.Read(make([]byte, 1))
	require.NotErrorIs(t, err, os.ErrDeadlineExceeded, "the connection was left open")
}

// The server is dialed also when the environment names an HTTP proxy, which can be Hiddify's own port.
func TestH_NoProxyFromEnvironment(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:12334")
	t.Setenv("http_proxy", "http://127.0.0.1:12334")
	var dialed []string
	_, err := DialTunnel(t.Context(), "example.com:80", TunnelDialOptions{
		Mode: "stream",
		DialContext: func(_ context.Context, _ string, address string) (net.Conn, error) {
			dialed = append(dialed, address)
			return nil, errors.New("no network")
		},
	})
	require.Error(t, err)
	require.NotEmpty(t, dialed)
	for _, address := range dialed {
		require.Equal(t, "example.com:80", address)
	}
}

// Close does not wait for the server to hear of it: on a dead network that took 5 seconds, for each
// outbound after the other. The server is still told, once.
func TestH_CloseDoesNotWait(t *testing.T) {
	told := make(chan struct{}, 8)
	release := make(chan struct{})
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if strings.Contains(req.URL.Path, "close") {
			told <- struct{}{}
			<-release
			return nil, errors.New("no network")
		}
		<-req.Context().Done()
		return nil, req.Context().Err()
	})}
	conn, err := newSplitConn(&sessionDialInfo{
		client: client, headerHost: "example.com", pushURL: "http://h/push?a=1",
		pullURL: "http://h/pull?a=1", finURL: "http://h/fin?a=1", closeURL: "http://h/close?a=1",
	}, TunnelDialOptions{}, &splitStreamCodec)
	require.NoError(t, err)
	closed := make(chan struct{})
	go func() {
		conn.Close()
		conn.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Error("Close waits for the server")
	}
	select {
	case <-told:
	case <-time.After(3 * time.Second):
		t.Error("the server was not told")
	}
	close(release)
	<-closed
	require.Empty(t, told)
}

// Deadlines of a stream or poll tunnel end a read of a silent server; they were ignored.
func TestH_QueuedConnDeadlines(t *testing.T) {
	conn := newQueuedConn()
	run := func(what func() error) {
		t.Helper()
		done := make(chan error, 1)
		go func() { done <- what() }()
		select {
		case err := <-done:
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		case <-time.After(3 * time.Second):
			t.Fatal("the deadline was ignored")
		}
	}
	conn.SetDeadline(time.Now().Add(20 * time.Millisecond))
	run(func() error { _, err := conn.Read(make([]byte, 1)); return err })
	run(func() error {
		for { // until its queue is full
			if _, err := conn.Write([]byte("x")); err != nil {
				return err
			}
		}
	})
	conn.SetDeadline(time.Time{})
	conn.rxc <- []byte("y")
	n, err := conn.Read(make([]byte, 1))
	require.NoError(t, err)
	require.Equal(t, 1, n)
}

// A WebSocket tunnel over TLS that works still does.
func TestH_WebSocketTLS(t *testing.T) {
	site := httptest.NewUnstartedServer(nil) // for its certificate
	site.StartTLS()
	defer site.Close()
	listener, err := stdtls.Listen("tcp", "127.0.0.1:0", &stdtls.Config{Certificates: site.TLS.Certificates})
	require.NoError(t, err)
	defer listener.Close()
	server := NewTunnelServer(TunnelServerOptions{Mode: "ws", AuthKey: "k"})
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				if result, conn, err := server.HandleConn(raw); err == nil && result == HandleStartTunnel {
					io.Copy(conn, conn)
				}
			}()
		}
	}()
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context: t.Context(), Logger: logger.NOP(), ServerAddress: "example.com",
		Options: option.OutboundTLSOptions{Enabled: true, Insecure: true},
	})
	require.NoError(t, err)
	conn, err := DialTunnel(t.Context(), listener.Addr().String(), TunnelDialOptions{
		Mode: "ws", TLSConfig: tlsConfig, AuthKey: "k", DialContext: (&net.Dialer{}).DialContext,
	})
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)
	reply := make([]byte, 5)
	_, err = io.ReadFull(conn, reply)
	require.NoError(t, err)
	require.Equal(t, "hello", string(reply))
}
