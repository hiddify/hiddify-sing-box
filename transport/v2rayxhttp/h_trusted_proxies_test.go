package xhttp

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hAddressHandler keeps the addresses the server gives for a connection: the source, which the
// log and the rules use, and the one of the connection itself.
type hAddressHandler struct {
	source, remote chan string
}

func (h *hAddressHandler) NewConnectionEx(_ context.Context, conn net.Conn, source M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.source <- source.String()
	h.remote <- conn.RemoteAddr().String()
	conn.Close()
}

type hWarnLogger struct {
	logger.ContextLogger
	warnings []string
}

func (l *hWarnLogger) WarnContext(_ context.Context, args ...any) {
	l.warnings = append(l.warnings, fmt.Sprint(args...))
}

func TestH_ClientAddress(t *testing.T) {
	const cdn = `"trusted_proxies": ["198.51.100.0/24", "127.0.0.1"],`
	for _, testCase := range []struct {
		name      string
		option    string
		peer      string
		forwarded []string
		want      string
	}{
		{"no proxy", "", "203.0.113.5:4000", nil, "203.0.113.5:4000"},
		{"a client that names another address", "", "203.0.113.5:4000", []string{"1.1.1.1"}, "203.0.113.5:4000"},
		{"a client that names a private address", "", "203.0.113.5:4000", []string{"127.0.0.1"}, "203.0.113.5:4000"},
		{"local nginx", "", "127.0.0.1:4000", []string{"203.0.113.5"}, "203.0.113.5:4000"},
		{"nginx in a container", "", "172.17.0.3:4000", []string{"203.0.113.5"}, "203.0.113.5:4000"},
		{"nginx over IPv6", "", "[::1]:4000", []string{"2001:db8::5"}, "[2001:db8::5]:4000"},
		{"nginx on a unique local address", "", "[fd00::1]:4000", []string{"203.0.113.5"}, "203.0.113.5:4000"},
		{"a client that names another address to nginx", "", "127.0.0.1:4000", []string{"1.1.1.1, 203.0.113.5"}, "203.0.113.5:4000"},
		{"the same in a header of its own", "", "127.0.0.1:4000", []string{"1.1.1.1", "203.0.113.5"}, "203.0.113.5:4000"},
		{"two local proxies", "", "127.0.0.1:4000", []string{"203.0.113.5, 10.0.0.2"}, "203.0.113.5:4000"},
		{"a client in the local network", "", "127.0.0.1:4000", []string{"192.168.1.9"}, "192.168.1.9:4000"},
		{"nginx without the header", "", "127.0.0.1:4000", nil, "127.0.0.1:4000"},
		{"garbage", "", "127.0.0.1:4000", []string{"unknown"}, "127.0.0.1:4000"},
		{"garbage before the client", "", "127.0.0.1:4000", []string{"x, 203.0.113.5"}, "203.0.113.5:4000"},
		{"with a port", "", "127.0.0.1:4000", []string{"203.0.113.5:1234"}, "203.0.113.5:4000"},
		{"IPv6 with a port", "", "127.0.0.1:4000", []string{"[2001:db8::5]:1234"}, "[2001:db8::5]:4000"},
		{"IPv4 in IPv6", "", "[::ffff:127.0.0.1]:4000", []string{"::ffff:203.0.113.5"}, "203.0.113.5:4000"},
		{"a CDN that is not listed", "", "198.51.100.7:4000", []string{"203.0.113.5"}, "198.51.100.7:4000"},
		{"a listed CDN", cdn, "198.51.100.7:4000", []string{"1.1.1.1, 203.0.113.5"}, "203.0.113.5:4000"},
		{"a listed CDN, then nginx", cdn, "127.0.0.1:4000", []string{"203.0.113.5, 198.51.100.7"}, "203.0.113.5:4000"},
		{"a CDN that is not listed, then nginx", "", "127.0.0.1:4000", []string{"203.0.113.5, 198.51.100.7"}, "198.51.100.7:4000"},
		{"past a listed CDN", cdn, "203.0.113.5:4000", []string{"1.1.1.1"}, "203.0.113.5:4000"},
		{"a list replaces the private addresses", cdn, "10.0.0.2:4000", []string{"203.0.113.5"}, "10.0.0.2:4000"},
		{"everything trusted, as before", `"trusted_proxies": ["0.0.0.0/0", "::/0"],`, "198.51.100.7:4000", []string{"203.0.113.5, 198.51.100.9"}, "203.0.113.5:4000"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			handler := &hAddressHandler{source: make(chan string, 1), remote: make(chan string, 1)}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			server, err := NewServer(ctx, logger.NOP(), hOptions(t, `{"mode":"stream-one",`+testCase.option+hBase+`}`), nil, handler)
			require.NoError(t, err)
			request := hRequest("POST", "/xh/", nil, 150).WithContext(ctx)
			request.RemoteAddr = testCase.peer
			for _, value := range testCase.forwarded {
				request.Header.Add("X-Forwarded-For", value)
			}
			require.Equal(t, http.StatusOK, hServe(server, request).Code)
			require.Equal(t, testCase.want, <-handler.source)
			require.Equal(t, testCase.want, <-handler.remote)
		})
	}
}

// The owner of a server behind a CDN is told once why the log shows the CDN's address.
func TestH_IgnoredForwardedForIsLoggedOnce(t *testing.T) {
	warnings := &hWarnLogger{ContextLogger: logger.NOP()}
	proxies := hNewTrustedProxies(hOptions(t, `{"mode":"stream-one",`+hBase+`}`))
	for range 3 {
		request := hRequest("POST", "/xh/", nil, 150)
		request.RemoteAddr = "198.51.100.7:4000"
		proxies.remoteAddr(request, warnings)
		require.Empty(t, warnings.warnings, "nothing was ignored")
	}
	for range 3 {
		request := hRequest("POST", "/xh/", nil, 150)
		request.RemoteAddr = "198.51.100.7:4000"
		request.Header.Set("X-Forwarded-For", "203.0.113.5")
		proxies.remoteAddr(request, warnings)
	}
	require.Len(t, warnings.warnings, 1)
	require.Contains(t, warnings.warnings[0], "trusted_proxies")

	request := hRequest("POST", "/xh/", nil, 150)
	request.ProtoMajor = 3
	request.RemoteAddr = "203.0.113.5:4000"
	require.IsType(t, &net.UDPAddr{}, proxies.remoteAddr(request, warnings))
}

func TestH_TrustedProxiesOption(t *testing.T) {
	require.Error(t, json.Unmarshal([]byte(`{"trusted_proxies": ["my-cdn"]}`), new(option.V2RayXHTTPOptions)))
	var options option.V2RayXHTTPOptions
	require.NoError(t, json.Unmarshal([]byte(`{"trusted_proxies": "10.0.0.0/8"}`), &options))
	proxies := hNewTrustedProxies(options)
	require.True(t, proxies.trusts(netip.MustParseAddr("10.1.2.3")))
	require.False(t, proxies.trusts(netip.MustParseAddr("127.0.0.1")))
}
