package xhttp

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/h2window"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// hFirstFrames returns what a client with these options sends to open a connection and a stream.
func hFirstFrames(t *testing.T, content string) (settings []http2.Setting, window uint32, headers *http2.MetaHeadersFrame) {
	options := hOptions(t, content)
	client, server := net.Pipe()
	defer server.Close()
	transport := hHTTP2Transport(func(context.Context) (net.Conn, error) { return client, nil }, options.H2Params.Build(), 0)
	go func() {
		request, _ := http.NewRequest("GET", "https://example.com/", nil)
		request.Header = options.GetRequestHeader()
		transport.RoundTrip(request)
	}()
	server.SetDeadline(time.Now().Add(10 * time.Second))
	_, err := io.ReadFull(server, make([]byte, len(http2.ClientPreface)))
	require.NoError(t, err)
	framer := http2.NewFramer(io.Discard, server)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	for headers == nil {
		frame, err := framer.ReadFrame()
		require.NoError(t, err)
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			frame.ForeachSetting(func(setting http2.Setting) error {
				settings = append(settings, setting)
				return nil
			})
		case *http2.WindowUpdateFrame:
			window = frame.Increment
		case *http2.MetaHeadersFrame:
			headers = frame
		}
	}
	return
}

// An XHTTP client opens an HTTP/2 connection as Chrome does. On iOS only the window of a stream is
// smaller.
func TestH_ChromiumFirstFrames(t *testing.T) {
	defer func() { h2window.Enabled = false }()
	for _, limited := range []bool{false, true} {
		h2window.Enabled = limited
		streamWindow := uint32(6 << 20)
		if limited {
			streamWindow = 256 << 10
		}
		settings, window, headers := hFirstFrames(t, `{"path": "/"}`)
		require.Equal(t, []http2.Setting{{ID: 1, Val: 65536}, {ID: 2, Val: 0}, {ID: 4, Val: streamWindow}, {ID: 6, Val: 262144}}, settings)
		require.EqualValues(t, 15<<20-65535, window)
		require.Equal(t, http2.PriorityParam{Exclusive: true, Weight: 219}, headers.Priority)
		var names []string
		for _, field := range headers.Fields {
			names = append(names, field.Name)
		}
		require.Equal(t, []string{
			":method", ":authority", ":scheme", ":path", "pragma", "cache-control", "sec-ch-ua-platform", "user-agent",
			"sec-ch-ua", "dnt", "sec-ch-ua-mobile", "accept", "sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest",
			"accept-encoding", "accept-language", "priority",
		}, names)
	}
}

func TestH_H2Params(t *testing.T) {
	settings, window, _ := hFirstFrames(t, `{"path": "/", "h2_params": {"max_receive_buffer_per_stream": 1000000,
		"max_receive_buffer_per_connection": 2000000, "max_read_frame_size": 32768, "max_decoder_header_table_size": 8192}}`)
	require.Equal(t, []http2.Setting{{ID: 1, Val: 8192}, {ID: 2, Val: 0}, {ID: 4, Val: 1000000}, {ID: 5, Val: 32768}, {ID: 6, Val: 262144}}, settings)
	require.EqualValues(t, 2000000-65535, window)
}

// With the small windows of iOS every download ends, although Chromium's client gives a window back
// only after 3 MB, and a download nobody reads holds no more than its first window.
func TestH_ChromiumSmallWindows(t *testing.T) {
	h2window.Enabled = true
	defer func() { h2window.Enabled = false }()
	const size = 20 << 20
	var stalled atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		piece := make([]byte, 16<<10)
		for sent := 0; sent < size; sent += len(piece) {
			if _, err := w.Write(piece); err != nil {
				return
			}
			if r.URL.Path == "/stalled" {
				w.(http.Flusher).Flush()
				stalled.Add(int64(len(piece)))
			}
		}
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	var dials atomic.Int32
	transport := hHTTP2Transport(func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		return tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
	}, nil, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	get := func(path string) (*http.Response, error) {
		request, err := http.NewRequestWithContext(ctx, "GET", server.URL+path, nil)
		if err != nil {
			return nil, err
		}
		return transport.RoundTrip(request)
	}
	const unread = 5
	for range unread {
		response, err := get("/stalled")
		require.NoError(t, err)
		defer response.Body.Close()
	}
	var wait sync.WaitGroup
	for range 20 {
		wait.Go(func() {
			response, err := get("/")
			if err != nil {
				t.Error(err)
				return
			}
			defer response.Body.Close()
			if n, err := io.Copy(io.Discard, response.Body); n != size || err != nil {
				t.Error("read ", n, " of ", size, ": ", err)
			}
		})
	}
	wait.Wait()
	require.LessOrEqual(t, stalled.Load(), int64(unread*(256<<10)))
	require.EqualValues(t, 1, dials.Load())
}
