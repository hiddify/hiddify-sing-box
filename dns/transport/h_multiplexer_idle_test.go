package transport

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// A shared DNS connection to a server that names no idle time of its own (EDNS0 TCP keepalive)
// serves the next query after 50 s without one, and no longer after a minute: with no limit at all,
// a connection a firewall dropped without a word would hold up a query. Time is moved by setting
// the end of the connection back, not by waiting.
func TestH_SharedConnectionIdleLimit(t *testing.T) {
	t.Parallel()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	var accepted atomic.Int32
	go func() {
		for {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer conn.Close()
				for {
					request, readErr := ReadMessage(conn)
					if readErr != nil {
						return
					}
					response := new(mDNS.Msg)
					response.SetReply(request)
					if WriteMessage(conn, request.Id, response) != nil {
						return
					}
				}
			}()
		}
	}()
	multiplexer := newQueryMultiplexer(queryMultiplexerOptions{
		dial: func(ctx context.Context) (net.Conn, error) {
			return net.Dial("tcp", listener.Addr().String())
		},
		retryReadError: true,
		tcpKeepalive:   true,
	})
	defer multiplexer.Close()
	exchange := func() {
		t.Helper()
		message := new(mDNS.Msg)
		message.SetQuestion("example.com.", mDNS.TypeA)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, exchangeErr := multiplexer.Exchange(ctx, message)
		require.NoError(t, exchangeErr)
	}
	pass := func(idle time.Duration) {
		t.Helper()
		conn, created, acquireErr := multiplexer.connection.Acquire(context.Background(), multiplexer.dialConn)
		require.NoError(t, acquireErr)
		require.False(t, created)
		conn.expiresAt.Add(-int64(idle))
		multiplexer.connection.Release(conn, true)
	}

	exchange()
	pass(50 * time.Second)
	exchange()
	require.EqualValues(t, 1, accepted.Load(), "a connection idle for 50 s serves the next query")
	pass(61 * time.Second)
	exchange()
	require.EqualValues(t, 2, accepted.Load(), "a connection idle for more than a minute is replaced")
}
