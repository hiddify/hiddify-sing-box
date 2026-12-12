package http2client

import (
	"io"
	"net"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

// The first HTTP/2 connection of a new transport: nothing has used the http.Transport before,
// so its HTTP/2 side is not set up yet. Hiddify had to set it up by hand before sing-box
// v1.15.0-beta.1 (it failed with errors.ErrUnsupported); upstream now does it in
// newTunnelTransport, and this keeps it so.
func TestH_HTTP2ClientConnOnFreshTransport(t *testing.T) {
	newConn, err := newTunnelTransport(&http.Transport{HTTP2: &http.HTTP2Config{}})
	require.NoError(t, err)
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	go io.Copy(io.Discard, serverConn)
	conn, err := newConn(clientConn)
	require.NoError(t, err)
	require.NoError(t, conn.Reserve())
	require.NoError(t, conn.Close())
}
