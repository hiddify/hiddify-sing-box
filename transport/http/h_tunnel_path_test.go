package http

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/auth"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

type pathTunnel struct{}

func (pathTunnel) NewTunnelRequest(_ context.Context, request TunnelRequest) {
	request.Reject(http.StatusTeapot, nil)
}

func (pathTunnel) MatchTunnelPath(requestURL *url.URL) bool {
	return strings.HasPrefix(requestURL.Path, "/secret/")
}

type anyPathTunnel struct{}

func (anyPathTunnel) NewTunnelRequest(_ context.Context, request TunnelRequest) {
	request.Reject(http.StatusTeapot, nil)
}

// HTTP/2 and HTTP/3 share this handler; in HTTP/3 the CONNECT protocol is the request's Proto.
func TestH_TunnelPathBeforePasswordOnConnect(t *testing.T) {
	serve := func(tunnel TunnelHandler, path string, withPassword bool) *httptest.ResponseRecorder {
		server := NewServer(ServerOptions{
			Authenticator: auth.NewAuthenticator([]auth.User{{Username: "user", Password: "password"}}),
			Logger:        log.NewNOPFactory().Logger(),
			Tunnels:       map[string]TunnelHandler{"connect-ip": tunnel},
		})
		request := httptest.NewRequest(http.MethodConnect, "https://example.org"+path, nil)
		request.URL = &url.URL{Scheme: "https", Host: "example.org", Path: path}
		request.Proto, request.ProtoMajor = "connect-ip", 3
		if withPassword {
			request.SetBasicAuth("user", "password")
		}
		recorder := httptest.NewRecorder()
		(&httpHandler{server: server}).ServeHTTP(recorder, request)
		return recorder
	}
	wrong := serve(pathTunnel{}, "/.well-known/masque/ip/*/*/", false)
	require.Equal(t, http.StatusNotFound, wrong.Code)
	require.Empty(t, wrong.Header())
	require.Equal(t, http.StatusNotFound, serve(pathTunnel{}, "/", true).Code)
	require.Equal(t, http.StatusUnauthorized, serve(pathTunnel{}, "/secret/*/*/", false).Code)
	require.Equal(t, http.StatusTeapot, serve(pathTunnel{}, "/secret/*/*/", true).Code)
	require.Equal(t, http.StatusUnauthorized, serve(anyPathTunnel{}, "/", false).Code)
}

// The connection stays open after the 404, so the error is not returned: it has to be logged,
// or a client with the wrong path leaves nothing in the server's log.
func TestH_WrongTunnelPathIsLoggedOnHTTP1(t *testing.T) {
	var output bytes.Buffer
	factory := log.NewDefaultFactory(context.Background(), log.Formatter{DisableColors: true}, &output, "", nil, false)
	require.NoError(t, factory.Start())
	defer factory.Close()
	server := NewServer(ServerOptions{
		Logger:  factory.Logger(),
		HTTP1:   true,
		Tunnels: map[string]TunnelHandler{"connect-ip": pathTunnel{}},
	})
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	clientConn.SetDeadline(time.Now().Add(10 * time.Second))
	go server.ServeConnection(context.Background(), serverConn, NewReader(serverConn), nil, M.ParseSocksaddr("192.0.2.1:1"), nil)
	request, err := http.NewRequest(http.MethodGet, "https://example.org/other/", nil)
	require.NoError(t, err)
	request.Header.Set("Connection", "Upgrade")
	request.Header.Set("Upgrade", "connect-ip")
	require.NoError(t, request.Write(clientConn))
	response, err := http.ReadResponse(bufio.NewReader(clientConn), request)
	require.NoError(t, err)
	_, err = io.Copy(io.Discard, response.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusNotFound, response.StatusCode)
	require.False(t, response.Close)
	require.Contains(t, output.String(), "process connection from 192.0.2.1:1: unexpected path: /other/")
}
