package common

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// A URL taken from a remote page that net/http cannot parse fails the request instead of
// crashing the app on a nil request.
func TestH_HttpGetBadURLIsAnError(t *testing.T) {
	var err error
	require.NotPanics(t, func() {
		_, err = HttpGet(N.SystemDialer, "http://2001:db8::1/")
	})
	require.Error(t, err)
}

// A service that takes the request and never answers is given up: at the latest after the timeout, and at
// once when the call is closed. The call stayed on "connecting" until the app restarted.
func TestH_SilentServiceIsGivenUp(t *testing.T) {
	require.Equal(t, requestTimeout, HttpClient(N.SystemDialer).Timeout)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	silent := make(chan net.Conn, 1)
	go func() {
		if conn, err := listener.Accept(); err == nil {
			silent <- conn // open, and never answered
		}
	}()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		response, err := HttpClientContext(ctx, N.SystemDialer).Get("https://" + listener.Addr().String())
		if err == nil {
			response.Body.Close()
		}
		done <- err
	}()
	conn := <-silent
	defer conn.Close()
	cancel()
	select {
	case err = <-done:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("the request goes on after the call closed")
	}
}

type hAnswer struct{ request *http.Request }

func (a *hAnswer) RoundTrip(request *http.Request) (*http.Response, error) {
	a.request = request
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader("hello"))}, nil
}

// The context of a request lasts until its answer is read, and is freed then.
func TestH_AnswerIsReadWithItsContext(t *testing.T) {
	answer := &hAnswer{}
	client := &http.Client{Transport: &contextTransport{context.Background(), answer}}
	response, err := client.Get("http://example.com/")
	require.NoError(t, err)
	require.NoError(t, answer.request.Context().Err())
	got, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	require.Equal(t, "hello", string(got))
	require.NoError(t, response.Body.Close())
	require.Error(t, answer.request.Context().Err())
}
