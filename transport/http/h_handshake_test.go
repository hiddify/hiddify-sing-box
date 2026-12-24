package http

import (
	std_bufio "bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

func hShortHandshake(t *testing.T) {
	old := hHandshakeTimeout
	hHandshakeTimeout = 200 * time.Millisecond
	t.Cleanup(func() { hHandshakeTimeout = old })
}

func hRequireHandshakeTimeout(t *testing.T, dial func() (net.Conn, error)) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		conn, err := dial()
		if conn != nil {
			conn.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want a timeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the dial still waits for a silent proxy")
	}
}

// A proxy that takes CONNECT and never answers does not hold the dial, and its socket is closed.
func TestH_SilentHTTPProxyEndsDial(t *testing.T) {
	hShortHandshake(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	closed := make(chan struct{})
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		reader := std_bufio.NewReader(conn)
		http.ReadRequest(reader)
		io.Copy(io.Discard, reader)
		close(closed)
	}()
	client, err := NewClient(ClientOptions{Server: M.SocksaddrFromNet(listener.Addr()), Version: 1})
	if err != nil {
		t.Fatal(err)
	}
	hRequireHandshakeTimeout(t, func() (net.Conn, error) {
		return client.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("198.51.100.42:443"))
	})
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the socket to the proxy stayed open")
	}
}
