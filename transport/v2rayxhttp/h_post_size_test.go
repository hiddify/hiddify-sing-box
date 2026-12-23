package xhttp

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	Xbadoption "github.com/sagernet/sing-box/common/xray/json/badoption"
	"github.com/sagernet/sing-box/common/xray/pipe"
	"github.com/sagernet/sing-box/hiddify/dynbuf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// postSizes uploads for a while to a server that takes all at once, and returns
// the largest post it got.
func postSizes(t *testing.T, options string) int64 {
	var largest atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		n, _ := io.Copy(io.Discard, r.Body)
		largest.Store(max(largest.Load(), n))
	}))
	t.Cleanup(server.CloseClientConnections)
	addr := M.ParseSocksaddr(strings.TrimPrefix(server.URL, "http://"))
	transport, err := NewClient(context.Background(), N.SystemDialer, addr, hOptions(t, options), nil)
	require.NoError(t, err)
	defer transport.Close()
	conn, err := transport.DialContext(context.Background())
	require.NoError(t, err)
	end := time.Now().Add(1500 * time.Millisecond)
	payload := bytes.Repeat([]byte("z"), 256<<10)
	stop := time.AfterFunc(time.Until(end), func() { conn.Close() })
	defer stop.Stop()
	for time.Now().Before(end) {
		if _, err := conn.Write(payload); err != nil {
			break
		}
	}
	conn.Close()
	return largest.Load()
}

// Posts grow to what the server allows where the network takes them at once.
func TestH_PostsGrowOnAFastNetwork(t *testing.T) {
	largest := postSizes(t, `{"mode":"packet-up","path":"/xh"}`)
	require.Greater(t, largest, int64(512<<10))
	require.LessOrEqual(t, largest, int64(1000000))
	largest = postSizes(t, `{"mode":"packet-up","path":"/xh","sc_max_each_post_bytes":"200000"}`)
	require.Greater(t, largest, int64(128<<10))
	require.LessOrEqual(t, largest, int64(200000))
}

// A connection that ends or has nothing to send holds nothing of the pool.
func TestH_PostSizeRests(t *testing.T) {
	empty := func() bool { return dynbuf.Shared.Used() == 0 }
	require.Eventually(t, empty, 5*time.Second, 10*time.Millisecond, "the connections of the other tests ended")
	size := hNewPostSize(1000000, Xbadoption.Range{From: 30, To: 30})
	size.sent(64<<10, 0)
	require.EqualValues(t, 2*128<<10, dynbuf.Shared.Used())
	reader, writer := pipe.New(pipe.WithChangingLimit(size.pipeLimit))
	done := make(chan error, 1)
	go func() {
		_, err := size.next(reader)
		done <- err
	}()
	require.Eventually(t, empty, 3*time.Second, 10*time.Millisecond)
	require.NoError(t, writer.Close())
	require.ErrorIs(t, <-done, io.EOF)
	size.Close()
}

// The time a post may take is the server's interval when that is longer.
func TestH_PostSizeFollowsTheInterval(t *testing.T) {
	size := hNewPostSize(1000000, Xbadoption.Range{From: 100, To: 200})
	defer size.Close()
	size.sent(64<<10, 150*time.Millisecond)
	require.EqualValues(t, 128<<10, size.Limit())
	size.sent(128<<10, 250*time.Millisecond)
	require.EqualValues(t, 128<<10, size.Limit())
}
