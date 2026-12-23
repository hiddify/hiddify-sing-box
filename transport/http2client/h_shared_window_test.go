package http2client

import (
	"context"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// Streams nobody reads must not stop the others on their connection.
func TestH_UnreadStreamsDoNotStopOthers(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	const size = 32 << 20
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go (&http2.Server{}).ServeConn(conn, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Write(make([]byte, size))
			})})
		}
	}()
	client := NewClient(Config{}, func(ctx context.Context) (net.Conn, bool, error) {
		conn, err := new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
		return conn, true, err
	})
	defer client.Close()
	open := func() net.Conn {
		stream, _, err := client.Open(context.Background(), Request{Method: http.MethodPost, Authority: "a", Scheme: "https", Path: "/"})
		require.NoError(t, err)
		return stream
	}
	for range 6 {
		defer open().Close()
	}
	time.Sleep(500 * time.Millisecond) // for their windows to fill
	stream := open()
	defer stream.Close()
	require.NoError(t, stream.SetReadDeadline(time.Now().Add(10*time.Second)))
	_, err = io.CopyN(io.Discard, stream, size)
	require.NoError(t, err)
}
