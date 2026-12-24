package xhttp

import (
	"bytes"
	"context"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"runtime"
	"strings"
	"sync"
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
	return postSizesOver(t, options, N.SystemDialer)
}

func postSizesOver(t *testing.T, options string, dialer N.Dialer) int64 {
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
	transport, err := NewClient(context.Background(), dialer, addr, hOptions(t, options), nil)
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

// slowDialer takes 1 MB per second of each connection, which take a while to open.
type slowDialer struct{ N.Dialer }

func (d slowDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	time.Sleep(200 * time.Millisecond)
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	return slowConn{conn}, err
}

type slowConn struct{ net.Conn }

func (c slowConn) Write(p []byte) (int, error) {
	time.Sleep(time.Duration(len(p)) * time.Second >> 20)
	return c.Conn.Write(p)
}

// Over HTTP/1.1 a post is written to memory first: that is not the network taking it.
func TestH_PostsStaySmallOnASlowNetwork(t *testing.T) {
	require.LessOrEqual(t, postSizesOver(t, `{"mode":"packet-up","path":"/xh"}`, slowDialer{N.SystemDialer}), int64(dynbuf.First))
}

// The wait for a new connection does not count.
func TestH_DialIsNotSending(t *testing.T) {
	var sending hSending
	before := time.Now().Add(-time.Second)
	require.GreaterOrEqual(t, sending.took(before), time.Second)
	hGotConn(httptrace.WithClientTrace(context.Background(), &httptrace.ClientTrace{GotConn: sending.start}))
	require.Less(t, sending.took(before), time.Second/2)
	hGotConn(context.Background())
}

func requirePoolEmpty(t *testing.T, message string) {
	require.Eventually(t, func() bool { return dynbuf.Shared.Used() == 0 }, 5*time.Second, 10*time.Millisecond, message)
}

// A connection that ends or has nothing to send holds nothing of the pool.
func TestH_PostSizeRests(t *testing.T) {
	requirePoolEmpty(t, "the connections of the other tests ended")
	size := hNewPostSize(1000000, Xbadoption.Range{From: 30, To: 30})
	require.EqualValues(t, dynbuf.First-size.piece, size.pipeLimit())
	require.EqualValues(t, dynbuf.First, dynbuf.Shared.Used())
	reader, _ := pipe.New(pipe.WithChangingLimit(size.pipeLimit))
	done := make(chan error, 1)
	go func() {
		_, err := size.next(reader)
		done <- err
	}()
	requirePoolEmpty(t, "it rests")
	reader.Interrupt()
	require.Error(t, <-done)
	size.Close()
}

// The time a post may take is the server's interval when that is longer.
func TestH_PostSizeFollowsTheInterval(t *testing.T) {
	size := hNewPostSize(1000000, Xbadoption.Range{From: 100, To: 200})
	defer size.Close()
	size.sent(dynbuf.First, 150*time.Millisecond)
	require.EqualValues(t, 2*dynbuf.First, size.Limit())
	size.sent(2*dynbuf.First, 250*time.Millisecond)
	require.EqualValues(t, 2*dynbuf.First, size.Limit())
}

// Hundreds of uploads at once, ended in every way (by the app while it writes, by the server, or left
// alone), leave no share of the pool, no goroutine and no memory behind.
func TestH_UploadsLeaveNothingBehind(t *testing.T) {
	var refuse atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() && rand.IntN(4) == 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			<-r.Context().Done()
			return
		}
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer server.Close()
	defer server.CloseClientConnections()
	addr := M.ParseSocksaddr(strings.TrimPrefix(server.URL, "http://"))
	round := func(connections int) {
		transport, err := NewClient(context.Background(), N.SystemDialer, addr, hOptions(t, `{"mode":"packet-up","path":"/xh"}`), nil)
		require.NoError(t, err)
		defer transport.Close()
		var group sync.WaitGroup
		for range connections {
			group.Go(func() {
				conn, err := transport.DialContext(context.Background())
				if err != nil {
					return
				}
				stop := time.AfterFunc(time.Duration(rand.IntN(400))*time.Millisecond, func() { conn.Close() })
				defer stop.Stop()
				defer conn.Close()
				payload := make([]byte, 1+rand.IntN(100<<10))
				for range rand.IntN(100) {
					if _, err := conn.Write(payload); err != nil {
						return
					}
				}
			})
		}
		group.Wait()
	}
	live := func() (heap uint64, goroutines int) {
		server.CloseClientConnections()
		http.DefaultClient.CloseIdleConnections()
		for range 3 {
			runtime.GC()
			time.Sleep(50 * time.Millisecond)
		}
		var stats runtime.MemStats
		runtime.ReadMemStats(&stats)
		return stats.HeapAlloc, runtime.NumGoroutine()
	}
	round(100) // what stays for good, as pools and caches
	requirePoolEmpty(t, "after the first round")
	heap, goroutines := live()
	refuse.Store(true)
	for range 5 {
		round(200)
	}
	requirePoolEmpty(t, "after all rounds")
	require.Eventually(t, func() bool {
		_, now := live()
		return now <= goroutines+5
	}, 10*time.Second, 100*time.Millisecond, "goroutines left")
	after, _ := live()
	require.Less(t, after, heap+(2<<20), "memory left")
}
