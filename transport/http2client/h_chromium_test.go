package http2client

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing/common"

	"github.com/stretchr/testify/require"
	xray "github.com/xtls/xray-core/common/http2"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

var hTestHeader = http.Header{
	"Content-Type":  {"application/grpc"},
	"User-Agent":    {"agent"},
	"Te":            {"trailers"},
	"X-Own":         {"1"},
	"Cache-Control": {"no-cache"},
	"Accept":        {"*/*"},
}

func hTestRequest() Request {
	return Request{Method: "POST", Authority: "example.com", Scheme: "https", Path: "/a/Tun", Header: common.Must1(NewHeader(hTestHeader))}
}

// hOpening is what a client sends up to its second request, byte by byte.
func hOpening(t *testing.T, server net.Conn) []byte {
	defer server.Close()
	server.SetDeadline(time.Now().Add(10 * time.Second))
	sent := new(bytes.Buffer)
	reader := io.TeeReader(server, sent)
	_, err := io.ReadFull(reader, make([]byte, len(http2.ClientPreface)))
	require.NoError(t, err)
	framer := http2.NewFramer(server, reader)
	var requests int
	for {
		frame, err := framer.ReadFrame()
		require.NoError(t, err)
		if frame.Header().Type == http2.FrameHeaders {
			if requests++; requests == 2 {
				return sent.Bytes()
			}
			require.NoError(t, framer.WriteSettings())
		} else if settings, ok := frame.(*http2.SettingsFrame); ok && settings.IsAck() {
			sent.Truncate(sent.Len() - frameHeaderSize) // it comes before or after the second request
		}
	}
}

// The bytes that open a connection and its first two requests are those of Xray's Chromium client.
func TestH_ChromiumOpening(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	client, server := net.Pipe()
	transport := &xray.Transport{Browser: xray.Chromium, DisableCompression: true, DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
		return client, nil
	}}
	go func() {
		for range 2 {
			body, _ := io.Pipe()
			request, _ := http.NewRequestWithContext(ctx, "POST", "https://example.com/a/Tun", body)
			request.Header = hTestHeader
			go transport.RoundTrip(request)
			time.Sleep(200 * time.Millisecond)
		}
	}()
	expected := hOpening(t, server)

	client2, server2 := net.Pipe()
	ours := NewClient(Config{HChromium: true}, func(context.Context) (net.Conn, bool, error) { return client2, true, nil })
	defer ours.Close()
	go func() {
		for range 2 {
			ours.Open(ctx, hTestRequest())
		}
	}()
	require.Equal(t, expected, hOpening(t, server2))
}

func hTestServer(t *testing.T, handler http.HandlerFunc) func(config Config) *Client {
	server := httptest.NewUnstartedServer(handler)
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	return func(config Config) *Client {
		client := NewClient(config, func(context.Context) (net.Conn, bool, error) {
			conn, err := tls.Dial("tcp", server.Listener.Addr().String(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}})
			return conn, true, err
		})
		t.Cleanup(func() { client.Close() })
		return client
	}
}

type hUpdateCounter struct {
	net.Conn
	updates *atomic.Int32
}

func (c hUpdateCounter) Write(p []byte) (int, error) {
	framer := http2.NewFramer(nil, bytes.NewReader(p))
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			break
		}
		if frame.Header().Type == http2.FrameWindowUpdate {
			c.updates.Add(1)
		}
	}
	return c.Conn.Write(p)
}

// Downloads end although the window is given back only after half of it, also with the smaller windows of
// iOS, and beside others that nobody reads.
func TestH_ChromiumDownloads(t *testing.T) {
	defer func() { h2window.Enabled = false }()
	const size = 40 << 20
	open := hTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		piece := make([]byte, 16<<10)
		for sent := 0; sent < size; sent += len(piece) {
			if _, err := w.Write(piece); err != nil {
				return
			}
		}
	})
	for _, limited := range []bool{false, true} {
		h2window.Enabled = limited
		client := open(Config{HChromium: true})
		var updates atomic.Int32
		dial := client.dial
		client.dial = func(ctx context.Context) (net.Conn, bool, error) {
			conn, isHTTP2, err := dial(ctx)
			return hUpdateCounter{conn, &updates}, isHTTP2, err
		}
		for range 5 {
			stalled, _, err := client.Open(context.Background(), hTestRequest())
			require.NoError(t, err)
			defer stalled.Close()
		}
		for range 3 {
			stream, _, err := client.Open(context.Background(), hTestRequest())
			require.NoError(t, err)
			stream.SetDeadline(time.Now().Add(30 * time.Second))
			n, err := io.Copy(io.Discard, stream)
			require.NoError(t, err)
			require.EqualValues(t, size, n)
			stream.Close()
		}
		if !limited {
			// 3 MB each of a stream, 7.5 MB of the connection; one for each 16 KB would be 15000
			require.Less(t, updates.Load(), int32(80))
		}
	}
}

// The error a gRPC server answers with was lost: the connection only ended.
func TestH_GRPCStatus(t *testing.T) {
	open := hTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("data"))
		w.Header().Set(http.TrailerPrefix+"Grpc-Status", r.Header.Get("X-Own"))
		w.Header().Set(http.TrailerPrefix+"Grpc-Message", "unknown%20service")
	})
	stream, _, err := open(Config{}).Open(context.Background(), hTestRequest())
	require.NoError(t, err)
	defer stream.Close()
	stream.SetDeadline(time.Now().Add(10 * time.Second))
	data, err := io.ReadAll(stream)
	require.Equal(t, "data", string(data))
	require.ErrorContains(t, err, "gRPC status 1: unknown service")
}

// A gRPC server closes a connection whose client sends PINGs while no stream is open.
func TestH_PingOnlyWithStreams(t *testing.T) {
	client, server := net.Pipe()
	ours := NewClient(Config{HChromium: true, HPingOnlyWithStreams: true, SendPingTimeout: 50 * time.Millisecond, PingTimeout: time.Minute},
		func(context.Context) (net.Conn, bool, error) { return client, true, nil })
	defer ours.Close()
	streams := make(chan *StreamConn, 2)
	openStream := func() {
		stream, _, err := ours.Open(context.Background(), hTestRequest())
		require.NoError(t, err)
		streams <- stream
	}
	go openStream()
	_, err := io.ReadFull(server, make([]byte, len(http2.ClientPreface)))
	require.NoError(t, err)
	framer := http2.NewFramer(server, server)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	next := func(kind http2.FrameType, wait time.Duration) error {
		server.SetReadDeadline(time.Now().Add(wait))
		for {
			frame, err := framer.ReadFrame()
			if err != nil {
				return err
			}
			if frame.Header().Type == kind {
				if ping, ok := frame.(*http2.PingFrame); ok {
					require.NoError(t, framer.WritePing(true, ping.Data))
				}
				return nil
			}
		}
	}
	require.NoError(t, framer.WriteSettings())
	require.NoError(t, next(http2.FramePing, 5*time.Second))
	(<-streams).Close()
	require.NoError(t, next(http2.FrameRSTStream, 5*time.Second))
	err = next(http2.FramePing, 300*time.Millisecond)
	var netErr net.Error
	require.True(t, errors.As(err, &netErr) && netErr.Timeout(), "PING without a stream: %v", err)
	go openStream()
	require.NoError(t, next(http2.FramePing, 5*time.Second))
}
