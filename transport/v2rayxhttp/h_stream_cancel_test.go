package xhttp

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A stream closed before the server's response headers arrive cancels its own request; that says
// nothing about the connection, so the client stays in use. It was marked closed, and with a
// shared xmux every such close (an application dropping a connection it had just opened) made
// the next stream dial a new TCP and TLS connection.
func TestH_XHTTPEarlyCloseKeepsTheClient(t *testing.T) {
	for _, h2 := range []bool{false, true} {
		name := "http/1.1"
		if h2 {
			name = "h2"
		}
		t.Run(name, func(t *testing.T) {
			received, cancelled := make(chan struct{}, 4), make(chan struct{}, 4)
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received <- struct{}{}
				select {
				case <-time.After(300 * time.Millisecond): // a server far away
					w.WriteHeader(http.StatusOK)
				case <-r.Context().Done():
					cancelled <- struct{}{}
				}
			}))
			var conns atomic.Int32
			server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
				if state == http.StateNew {
					conns.Add(1)
				}
			}
			server.EnableHTTP2 = h2
			server.StartTLS()
			defer server.Close()

			client := hDialerClient(t, "2")
			client.client = server.Client()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			open := func() {
				reader, _, _, err := client.OpenStream(ctx, server.URL+"/xh/session", "session", nil, false)
				require.NoError(t, err)
				select {
				case <-received:
				case <-time.After(3 * time.Second):
					t.Fatal("the request did not reach the server")
				}
				require.NoError(t, reader.Close()) // before the response headers
				select {
				case <-cancelled:
				case <-time.After(3 * time.Second):
					t.Fatal("the request was not cancelled")
				}
				time.Sleep(50 * time.Millisecond) // the request goroutine sees its error
			}
			open()
			require.False(t, client.IsClosed(), "a stream closed early retired the client")
			open()
			require.False(t, client.IsClosed())
			if h2 {
				require.Equal(t, int32(1), conns.Load(), "both streams go over the one connection")
			}
		})
	}
}

// A request that fails by itself still retires the client, also when the stream is closed after.
func TestH_XHTTPFailedStreamStillRetiresTheClient(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, _, err := w.(http.Hijacker).Hijack()
		if err == nil {
			conn.Close() // the connection breaks before an answer
		}
	}))
	defer server.Close()
	client := hDialerClient(t, "2")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	reader, _, _, err := client.OpenStream(ctx, server.URL+"/xh/session", "session", nil, false)
	if err == nil {
		require.Eventually(t, client.IsClosed, 3*time.Second, 10*time.Millisecond)
		reader.Close()
	}
	require.True(t, client.IsClosed())
}
