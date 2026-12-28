package xhttp

import (
	"context"
	"io"
	"net"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hNestedDialer makes another XHTTP connection, with the context it was given, before each
// connection: what a TLS handshake does that asks for its ECH config through the proxy.
type hNestedDialer struct {
	N.Dialer
	inner  func(ctx context.Context) (net.Conn, error)
	dials  atomic.Int32
	traced atomic.Int32
}

func (d *hNestedDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.dials.Add(1)
	if httptrace.ContextClientTrace(ctx) != nil {
		d.traced.Add(1)
	}
	conn, err := d.inner(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if err = hEchoes(conn, "nested"); err != nil {
		return nil, err
	}
	return d.Dialer.DialContext(ctx, network, destination)
}

func hEchoes(conn net.Conn, payload string) error {
	if _, err := conn.Write([]byte(payload)); err != nil {
		return err
	}
	_, err := io.ReadFull(conn, make([]byte, len(payload)))
	return err
}

// The trace of an XHTTP request came along to a connection made while it dialled, and the first
// upload of that one called it without a connection: the core crashed (hiddify-app#3123).
func TestH_XHTTPNestedDialHasNoTrace(t *testing.T) {
	const content = `{"mode":"packet-up","path":"/xh"}`
	inner, err := NewClient(context.Background(), N.SystemDialer, hStartServer(t, hOptions(t, content), nil), hOptions(t, content), nil)
	require.NoError(t, err)
	defer inner.Close()

	for _, alpn := range []string{"http/1.1", "h2", "h3"} {
		t.Run(alpn, func(t *testing.T) {
			var (
				clientTLS tls.Config
				addr      M.Socksaddr
			)
			if alpn == "h3" {
				var serverTLS tls.ServerConfig
				serverTLS, clientTLS = hNewHTTP3Pair(t)
				addr = hStartPacketServer(t, hOptions(t, content), serverTLS)
			} else {
				var serverTLS tls.ServerConfig
				serverTLS, clientTLS = hNewTLSPair(t, []string{alpn})
				addr = hStartServer(t, hOptions(t, content), serverTLS)
			}
			dialer := &hNestedDialer{Dialer: N.SystemDialer, inner: inner.DialContext}
			outer, err := NewClient(context.Background(), dialer, addr, hOptions(t, content), clientTLS)
			require.NoError(t, err)
			defer outer.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := outer.DialContext(ctx)
			require.NoError(t, err)
			defer conn.Close()
			require.Equal(t, addr.String(), conn.RemoteAddr().String(), "the address of the nested connection")
			require.NoError(t, hEchoes(conn, "outer"))
			require.NotZero(t, dialer.dials.Load())
			require.Zero(t, dialer.traced.Load(), "the dial got the request's trace")
		})
	}
}

// The same from the other side: a request of someone else that dials through XHTTP hears nothing of
// the requests XHTTP makes.
func TestH_XHTTPDialIgnoresCallersTrace(t *testing.T) {
	for _, mode := range []string{"packet-up", "stream-one"} {
		t.Run(mode, func(t *testing.T) {
			content := `{"mode":"` + mode + `","path":"/xh"}`
			var alpn []string
			var serverTLS tls.ServerConfig
			var clientTLS tls.Config
			if mode == "stream-one" {
				alpn = []string{"h2"}
				serverTLS, clientTLS = hNewTLSPair(t, alpn)
			}
			transport, err := NewClient(context.Background(), N.SystemDialer, hStartServer(t, hOptions(t, content), serverTLS), hOptions(t, content), clientTLS)
			require.NoError(t, err)
			defer transport.Close()
			var calls atomic.Int32
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := transport.DialContext(httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
				GotConn:      func(httptrace.GotConnInfo) { calls.Add(1) },
				WroteRequest: func(httptrace.WroteRequestInfo) { calls.Add(1) },
			}))
			require.NoError(t, err)
			defer conn.Close()
			require.NoError(t, hEchoes(conn, "data"))
			require.Zero(t, calls.Load())
		})
	}
}

// Only the trace is gone from the context.
func TestH_WithoutTraceKeepsTheRest(t *testing.T) {
	type key struct{}
	require.Equal(t, context.Background(), hWithoutTrace(context.Background()))

	parent, cancel := context.WithTimeout(context.WithValue(context.Background(), key{}, "value"), time.Hour)
	defer cancel()
	ctx := hWithoutTrace(httptrace.WithClientTrace(parent, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { t.Error("called") }}))
	require.Nil(t, httptrace.ContextClientTrace(ctx))
	require.Equal(t, "value", ctx.Value(key{}))
	expected, _ := parent.Deadline()
	deadline, hasDeadline := ctx.Deadline()
	require.True(t, hasDeadline)
	require.Equal(t, expected, deadline)

	var called bool
	traced := httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { called = true }})
	hGotConn(traced) // a trace added later works, alone
	require.True(t, called)

	child, cancelChild := context.WithCancel(ctx)
	defer cancelChild()
	cancel()
	select {
	case <-child.Done():
	case <-time.After(4 * time.Second):
		t.Fatal("not cancelled")
	}
	require.ErrorIs(t, ctx.Err(), context.Canceled)
}
