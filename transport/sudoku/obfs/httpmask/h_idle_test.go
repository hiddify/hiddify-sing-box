package httpmask

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime/metrics"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// hWakeups returns how many goroutine wakeups the scheduler has sampled (one in eight).
func hWakeups() (n uint64) {
	sample := []metrics.Sample{{Name: "/sched/latencies:seconds"}}
	metrics.Read(sample)
	for _, c := range sample[0].Value.Float64Histogram().Counts {
		n += c
	}
	return n
}

func hSplitConns(t *testing.T) map[string]func() net.Conn {
	var mu sync.Mutex
	var uploaded []byte
	stop := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet { // the pull stays open, as on a quiet tunnel
			select {
			case <-stop:
			case <-r.Context().Done():
			}
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		uploaded = append(uploaded, b...)
		mu.Unlock()
	}))
	t.Cleanup(func() { close(stop); server.Close() })
	info := func() *sessionDialInfo {
		return &sessionDialInfo{
			client: server.Client(), headerHost: "example.com",
			pushURL: server.URL + "/push?a=1", pullURL: server.URL + "/pull?a=1",
			finURL: server.URL + "/fin?a=1", closeURL: server.URL + "/close?a=1",
		}
	}
	return map[string]func() net.Conn{
		"poll": func() net.Conn {
			c, err := newSplitConn(info(), TunnelDialOptions{}, &splitPollCodec)
			require.NoError(t, err)
			return c
		},
		"stream": func() net.Conn {
			c, err := newSplitConn(info(), TunnelDialOptions{}, &splitStreamCodec)
			require.NoError(t, err)
			return c
		},
	}
}

func TestH_IdleSplitConnDoesNotWakeUp(t *testing.T) {
	for name, dial := range hSplitConns(t) {
		t.Run(name, func(t *testing.T) {
			for range 20 {
				c := dial()
				t.Cleanup(func() { c.Close() })
				_, err := c.Write([]byte("hello"))
				require.NoError(t, err)
			}
			time.Sleep(500 * time.Millisecond)
			before := hWakeups()
			time.Sleep(time.Second)
			// 20 connections that wake every 5 ms are 4000 wakeups, about 500 sampled
			require.Less(t, hWakeups()-before, uint64(100))
		})
	}
}
