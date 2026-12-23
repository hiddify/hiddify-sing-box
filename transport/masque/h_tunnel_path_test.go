package masque

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	transportHTTP "github.com/sagernet/sing-box/transport/http"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

const testTunnelPath = "/secret/{target}/{ipproto}/"

func newPathTestServer(t *testing.T) *transportHTTP.Server {
	t.Helper()
	tunnel, err := NewServer(ServerOptions{
		Context: context.Background(),
		Logger:  log.NewNOPFactory().Logger(),
		Path:    testTunnelPath,
		Address: []netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")},
	})
	require.NoError(t, err)
	return transportHTTP.NewServer(transportHTTP.ServerOptions{
		Authenticator: auth.NewAuthenticator([]auth.User{{Username: "user", Password: "password"}}),
		Logger:        log.NewNOPFactory().Logger(),
		HTTP1:         true,
		Tunnels:       map[string]transportHTTP.TunnelHandler{"connect-ip": tunnel},
	})
}

func servePathTest(t *testing.T) net.Conn {
	t.Helper()
	server := newPathTestServer(t)
	clientConn, serverConn := net.Pipe()
	go server.ServeConnection(context.Background(), serverConn, transportHTTP.NewReader(serverConn), nil, M.ParseSocksaddr("192.0.2.1:1"), nil)
	t.Cleanup(func() { clientConn.Close() })
	clientConn.SetDeadline(time.Now().Add(10 * time.Second))
	return clientConn
}

func upgradeRequest(t *testing.T, path string, upgrade bool) (int, http.Header, string) {
	t.Helper()
	conn := servePathTest(t)
	request, err := http.NewRequest(http.MethodGet, "https://example.org"+path, nil)
	require.NoError(t, err)
	if upgrade {
		request.Header.Set("Connection", "Upgrade")
		request.Header.Set("Upgrade", "connect-ip")
	}
	go request.Write(conn)
	response, err := http.ReadResponse(bufio.NewReader(conn), request)
	require.NoError(t, err)
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	require.NoError(t, err)
	response.Header.Del("Date")
	return response.StatusCode, response.Header, string(body)
}

// Whoever does not know the path must not learn that there is a tunnel: the answer is the one of
// any page that does not exist. The password is asked for on the server's own path only.
func TestH_WrongPathDoesNotAskForPassword(t *testing.T) {
	status, header, body := upgradeRequest(t, "/no-such-page", false)
	require.Equal(t, http.StatusNotFound, status)
	for _, path := range []string{"/", "/other/*/*/", "/.well-known/masque/ip/*/*/"} {
		wrongStatus, wrongHeader, wrongBody := upgradeRequest(t, path, true)
		require.Equal(t, status, wrongStatus, path)
		require.Equal(t, header, wrongHeader, path)
		require.Equal(t, body, wrongBody, path)
	}
	status, header, _ = upgradeRequest(t, "/secret/*/*/", true)
	require.Equal(t, http.StatusUnauthorized, status)
	require.NotEmpty(t, header.Get("WWW-Authenticate"))
}
