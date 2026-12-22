package xhttp

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"testing"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// An open stream-one connection holds no large buffer. Go's HTTP/2 client held 512 KB for each
// one to a Go server, as Xray's is, and iOS ended the VPN process, which may use 50 MB
// (hiddify-app #3023). The data still arrives whole.
func TestH_OpenStreamsHoldLittleMemory(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.(http.Flusher).Flush()
		buffer := make([]byte, 4096)
		for {
			n, err := r.Body.Read(buffer)
			w.Write(buffer[:n])
			w.(http.Flusher).Flush()
			if err != nil {
				return
			}
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()

	tlsConfig, err := tls.NewClient(context.Background(), logger.NOP(), "example.com", option.OutboundTLSOptions{
		Enabled: true, ServerName: "example.com", Insecure: true, ALPN: []string{"h2"},
	})
	require.NoError(t, err)
	client, err := NewClient(context.Background(), N.SystemDialer, M.SocksaddrFromNet(server.Listener.Addr()),
		hOptions(t, `{"mode": "stream-one", "path": "/"}`), tlsConfig)
	require.NoError(t, err)
	defer client.Close()

	const streams = 20
	sent := make([]byte, 100_000)
	for i := range sent {
		sent[i] = byte(i * 7 / 3)
	}
	heap := func() int64 {
		runtime.GC()
		runtime.GC() // a sync.Pool keeps what it holds over one
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return int64(stats.HeapAlloc)
	}
	before := heap()
	for range streams {
		conn, err := client.DialContext(context.Background())
		require.NoError(t, err)
		defer conn.Close()
		go conn.Write(sent)
		got := make([]byte, len(sent))
		_, err = io.ReadFull(conn, got)
		require.NoError(t, err)
		require.Equal(t, sent, got)
	}
	each := (heap() - before) / streams
	t.Log("bytes held for each stream: ", each)
	require.Less(t, each, int64(128<<10))
}
