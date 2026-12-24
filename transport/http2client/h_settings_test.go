package http2client

import (
	"context"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// A server that never sends its SETTINGS fails the streams that wait for them, and the next stream
// gets a new connection.
func TestH_ConnectionWithoutSettingsIsReplaced(t *testing.T) {
	old := hSettingsTimeout
	hSettingsTimeout = 300 * time.Millisecond
	defer func() { hSettingsTimeout = old }()
	var dials atomic.Int32
	client := NewClient(Config{HChromium: true}, func(context.Context) (net.Conn, bool, error) {
		local, remote := net.Pipe()
		if dials.Add(1) == 1 {
			go io.Copy(io.Discard, remote)
		} else {
			go new(http2.Server).ServeConn(remote, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})})
		}
		return local, true, nil
	})
	defer client.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	first, _, err := client.Open(ctx, hTestRequest())
	require.NoError(t, err)
	defer first.Close()
	_, _, err = client.Open(ctx, hTestRequest())
	require.ErrorContains(t, err, "no SETTINGS")
	second, _, err := client.Open(ctx, hTestRequest())
	require.NoError(t, err)
	second.Close()
	require.EqualValues(t, 2, dials.Load())
}
