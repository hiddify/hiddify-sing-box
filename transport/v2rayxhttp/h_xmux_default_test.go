package xhttp

import (
	"context"
	"net"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// Without xmux, proxy connections share three HTTP connections, as Xray's do. The default was
// max_concurrency 1: twenty proxy connections open at once made twenty TCP and TLS handshakes,
// one or two seconds each to a CDN from a filtered network (hiddify-app#2639).
func TestH_XHTTPDefaultXmuxSharesThreeConnections(t *testing.T) {
	for _, content := range []string{`{` + hBase + `}`, `{` + hBase + `,"xmux":{}}`} {
		t.Run(content, func(t *testing.T) {
			serverTLS, clientTLS := hNewTLSPair(t, []string{"h2"})
			addr := hStartServer(t, hOptions(t, content), serverTLS)
			dialer := &hCountingDialer{}
			transport, err := NewClient(context.Background(), dialer, addr, hOptions(t, content), clientTLS)
			require.NoError(t, err)
			defer transport.Close()

			const streams = 20
			conns := make([]net.Conn, streams)
			var wg sync.WaitGroup
			for i := range streams {
				wg.Add(1)
				go func() {
					defer wg.Done()
					conns[i] = hEcho(t, transport, []byte("hello"))
				}()
			}
			wg.Wait()
			for _, conn := range conns {
				if conn != nil {
					conn.Close()
				}
			}
			require.LessOrEqual(t, dialer.dials.Load(), int32(3),
				"%d proxy connections open at once made %d connections to the server", streams, dialer.dials.Load())
		})
	}
}
