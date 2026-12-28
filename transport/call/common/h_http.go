package common

import (
	"context"
	"io"
	"net/http"
	"time"

	N "github.com/sagernet/sing/common/network"
)

// requestTimeout bounds one request to a call service, with its answer. Without it a service, or
// a filter, that took the connection and never answered kept the call on "connecting" until the
// app restarted.
const requestTimeout = time.Minute

// HttpClientContext is an HttpClient whose requests also end with ctx, the life of the call or of
// its connect.
func HttpClientContext(ctx context.Context, dialer N.Dialer) *http.Client {
	client := HttpClient(dialer)
	client.Transport = &contextTransport{ctx, client.Transport}
	return client
}

type contextTransport struct {
	ctx  context.Context
	base http.RoundTripper
}

func (t *contextTransport) RoundTrip(request *http.Request) (*http.Response, error) {
	ctx, cancel := context.WithCancel(request.Context())
	stop := context.AfterFunc(t.ctx, cancel)
	response, err := t.base.RoundTrip(request.WithContext(ctx))
	if err != nil {
		stop()
		cancel()
		return nil, err
	}
	response.Body = &contextBody{response.Body, func() { stop(); cancel() }}
	return response, nil
}

// contextBody frees the context of a request once its answer is read.
type contextBody struct {
	io.ReadCloser
	release func()
}

func (b *contextBody) Close() error {
	defer b.release()
	return b.ReadCloser.Close()
}
