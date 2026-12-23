package xhttp

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"sync/atomic"
	"time"

	xnet "github.com/sagernet/sing-box/common/xray/net"
	"github.com/sagernet/sing-box/hiddify/h2frame"
	"github.com/sagernet/sing-box/hiddify/h2window"

	"github.com/xtls/xray-core/common/http2"
)

// hHTTP2Transport is an HTTP/2 client whose frames look like Chromium's, by Xray's copy of Go's
// client: SETTINGS, the connection's window, the order of the headers and their priority.
//
// h2frame keeps the upload buffers at 16 KB. Chromium sends no larger frames either.
func hHTTP2Transport(dial func(context.Context) (net.Conn, error), params *http.HTTP2Config, keepAlivePeriod time.Duration) http.RoundTripper {
	limited := h2window.Enabled
	transport := http2.ClientConfig{
		Dial: func(ctx context.Context) (net.Conn, error) {
			conn, err := dial(ctx)
			if err != nil {
				return nil, err
			}
			conn = h2frame.NewConn(conn)
			if limited {
				conn = h2window.NewLazyConn(conn)
			}
			return conn, nil
		},
		HTTP2:           params,
		IdleConnTimeout: xnet.ConnIdleTimeout,
		ReadIdleTimeout: keepAlivePeriod,
		Browser:         http2.Chromium,
	}.NewHTTP2Transport()
	if limited {
		return &hWindowTransport{transport}
	}
	return transport
}

// hWindowTransport tells the connection what is read of each response, where memory is short
// (iOS): Chromium's client tells the server only after 3 MB, and there a stream may not have that
// much.
type hWindowTransport struct {
	*http2.Transport
}

// hStream is where a request went. A request sent again gets another one.
type hStream struct {
	conn *h2window.Conn
	id   atomic.Uint32
}

func (t *hWindowTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	var current atomic.Pointer[hStream]
	trace := &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if conn, ok := info.Conn.(*h2window.Conn); ok {
				current.Store(&hStream{conn: conn})
			}
		},
		// Called with the client's write lock held, which it keeps until the HEADERS frame is
		// written: the next stream of the connection is this one.
		WroteHeaderField: func(key string, _ []string) {
			if stream := current.Load(); stream != nil && key == ":method" {
				stream.conn.OnNextStream(stream.id.Store)
			}
		},
	}
	response, err := t.Transport.RoundTrip(request.WithContext(httptrace.WithClientTrace(request.Context(), trace)))
	if err != nil {
		return nil, err
	}
	if stream := current.Load(); stream != nil {
		response.Body = &hReportedBody{response.Body, stream}
	}
	return response, nil
}

type hReportedBody struct {
	io.ReadCloser
	stream *hStream
}

func (b *hReportedBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if n > 0 {
		b.stream.conn.Consumed(b.stream.id.Load(), n)
	}
	return n, err
}
