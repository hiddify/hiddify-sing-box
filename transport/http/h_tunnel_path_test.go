package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/common/auth"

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
