package xhttp

import (
	"context"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptrace"
	"strings"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	xnet "github.com/sagernet/sing-box/common/xray/net"
	"github.com/sagernet/sing-box/hiddify/h2frame"
	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing-box/option"

	"github.com/xtls/xray-core/common/http2"
	xtls "github.com/xtls/xray-core/transport/internet/tls"
)

// hBrowser is whose HTTP/2 and User-Agent go with the TLS fingerprint, as in Xray: a server that sees Firefox's
// ClientHello and Chromium's frames knows that it is neither. Any but Firefox and Safari is Chromium. Where
// memory is short it is always Chromium: Firefox gives each stream 12 MB, which h2window does not limit.
func hBrowser(tlsConfig tls.Config) (browser http2.Browser, userAgent string) {
	if client, _, ok := tls.UTLSHelloID(tlsConfig); ok && !h2window.Enabled {
		switch client {
		case "Firefox":
			return http2.Firefox, "firefox"
		case "Safari":
			return http2.Safari, "safari"
		}
	}
	return http2.Chromium, "chrome"
}

// hKeepAlive is the ReadIdleTimeout for hKeepAlivePeriod: with none it is the browser's own, and a negative one
// turns the PINGs off. Chromium's 0 stands for a PING with its next frame after 10 s of silence.
func hKeepAlive(browser http2.Browser, period time.Duration) time.Duration {
	if period != 0 {
		return period
	}
	return xtls.BrowserKeepAlivePeriod(browser)
}

// hWithUserAgent returns options with the User-Agent, unless they have one.
func hWithUserAgent(options *option.V2RayXHTTPBaseOptions, userAgent string) *option.V2RayXHTTPBaseOptions {
	for name := range options.Headers {
		if strings.EqualFold(name, "User-Agent") {
			return options
		}
	}
	changed := *options
	changed.Headers = maps.Clone(options.Headers)
	if changed.Headers == nil {
		changed.Headers = make(map[string]string)
	}
	changed.Headers["User-Agent"] = userAgent
	return &changed
}

// hHTTP2Transport is an HTTP/2 client whose frames look like those of browser, by Xray's copy of Go's
// client: SETTINGS, the connection's window, the order of the headers and their priority.
//
// h2frame keeps the upload buffers at 16 KB. Chromium sends no larger frames either.
func hHTTP2Transport(dial func(context.Context) (net.Conn, error), params *http.HTTP2Config, keepAlivePeriod time.Duration, browser http2.Browser) http.RoundTripper {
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
		ReadIdleTimeout: hKeepAlive(browser, keepAlivePeriod),
		Browser:         browser,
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
