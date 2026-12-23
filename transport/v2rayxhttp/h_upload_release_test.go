package xhttp

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hFarDialer is a server far away: what it answers comes late.
type hFarDialer struct {
	N.Dialer
	delay time.Duration
}

type hFarConn struct {
	net.Conn
	delay time.Duration
}

func (c *hFarConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == nil {
		time.Sleep(c.delay)
	}
	return n, err
}

func (d *hFarDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return &hFarConn{conn, d.delay}, nil
}

// An upload still waits for its answer when the next ones move to another client: its client is not
// closed under it.
func TestH_XHTTPUploadIsAnsweredAfterTheMove(t *testing.T) {
	const content = `{"mode":"packet-up",` + hBase + `,"sc_min_posts_interval_ms":"1","xmux":{"max_concurrency":"1","h_max_request_times":"4"}}`
	serverTLS, clientTLS := hNewTLSPair(t, []string{"h2"})
	addr := hStartServer(t, hOptions(t, `{"mode":"packet-up",`+hBase+`}`), serverTLS)
	transport, err := NewClient(context.Background(), &hFarDialer{N.SystemDialer, 30 * time.Millisecond}, addr, hOptions(t, content), clientTLS)
	require.NoError(t, err)
	defer transport.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	conn, err := transport.DialContext(ctx)
	require.NoError(t, err)
	defer conn.Close()
	var sent []byte
	for i := range 40 {
		payload := []byte{'p', byte('a' + i), 'x', 'y', 'z'}
		_, err = conn.Write(payload)
		require.NoError(t, err, "upload %d", i)
		sent = append(sent, payload...)
		time.Sleep(5 * time.Millisecond)
	}
	echoed := make([]byte, len(sent))
	_, err = io.ReadFull(conn, echoed)
	require.NoError(t, err)
	require.Equal(t, sent, echoed)
}
