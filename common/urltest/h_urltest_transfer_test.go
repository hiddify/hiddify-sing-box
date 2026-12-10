package urltest

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// hTransferServer serves the speed test contract: /__up reads the upload, /__down?bytes=n sends n
// bytes, or only short of them.
func hTransferServer(t *testing.T, short int) *httptest.Server {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__up":
			io.Copy(io.Discard, r.Body)
		case "/__down":
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			w.Header().Set("Content-Length", strconv.Itoa(n-short))
			w.Write(make([]byte, n-short))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(server.Close)
	return server
}

// hStallDialer is a path that lets the first budget bytes of a connection up, then stalls, the
// way a filter throttles a stream past its first kilobytes.
type hStallDialer struct {
	hPlainDialer
	budget int
}

func (d *hStallDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.hPlainDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return &hStallConn{Conn: conn, left: d.budget, closed: make(chan struct{})}, nil
}

type hStallConn struct {
	net.Conn
	left      int
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *hStallConn) Write(p []byte) (int, error) {
	if len(p) > c.left {
		<-c.closed
		return 0, net.ErrClosed
	}
	c.left -= len(p)
	return c.Conn.Write(p)
}

func (c *hStallConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// The upload and the download must both get through: a path that stalls the upload, a download
// that comes short, and an endpoint that is not one fail.
func TestH_URLTestTransfer(t *testing.T) {
	server := hTransferServer(t, 0)
	require.NoError(t, URLTestTransfer(context.Background(), server.URL+"/", &hPlainDialer{}, 64<<10, 128<<10))

	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	require.Error(t, URLTestTransfer(ctx, server.URL, &hStallDialer{budget: 8 << 10}, 64<<10, 128<<10), "the upload stalls")

	short := hTransferServer(t, 1024)
	require.Error(t, URLTestTransfer(context.Background(), short.URL, &hPlainDialer{}, 64<<10, 128<<10), "the download comes short")

	notFound := httptest.NewServer(http.NotFoundHandler())
	defer notFound.Close()
	require.Error(t, URLTestTransfer(context.Background(), notFound.URL, &hPlainDialer{}, 1024, 1024))

	require.Error(t, URLTestTransfer(context.Background(), server.URL, &hPlainDialer{refuse: true}, 1024, 1024))
}

// A direction of 0 bytes is not tried: a path that stalls the upload passes a download-only
// check, and an endpoint that sends short passes an upload-only one.
func TestH_URLTestTransferOneWay(t *testing.T) {
	server := hTransferServer(t, 0)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	require.NoError(t, URLTestTransfer(ctx, server.URL, &hStallDialer{budget: 8 << 10}, 0, 128<<10), "download only")
	short := hTransferServer(t, 1024)
	require.NoError(t, URLTestTransfer(context.Background(), short.URL, &hPlainDialer{}, 4<<10, 0), "upload only")
	require.NoError(t, URLTestTransfer(context.Background(), short.URL, &hPlainDialer{}, 0, 0), "nothing to move")
}
