package http

import (
	"io"
	"net"
	"testing"

	"github.com/sagernet/sing-box/common/httpclient"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// The first HTTP/2 connection of a new transport: nothing has used the underlying
// http.Transport before, so its HTTP/2 side is not set up yet.
func TestH_HTTP2ClientConnOnFreshTransport(t *testing.T) {
	transport, err := httpclient.ConfigureHTTP2Transport(option.HTTP2Options{})
	require.NoError(t, err)
	clientConn, serverConn := net.Pipe()
	defer serverConn.Close()
	go io.Copy(io.Discard, serverConn)
	http2Conn, err := newHTTP2ClientConn(transport, clientConn)
	require.NoError(t, err)
	require.False(t, http2Conn.isClosed())
	require.True(t, http2Conn.reserveNewRequest())
	http2Conn.Close()
}
