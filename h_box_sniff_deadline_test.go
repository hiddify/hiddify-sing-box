//go:build with_sudoku && with_quic

package box_test

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// hStartSplitProxy forwards to a local port; what the client sends arrives in two halves, 200 ms
// apart, as on a slow link that cuts a record in two.
func hStartSplitProxy(t *testing.T, port int) int {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(port))
			if err != nil {
				client.Close()
				return
			}
			go func() {
				defer client.Close()
				io.Copy(client, server)
			}()
			go func() {
				defer server.Close()
				buffer := make([]byte, 64*1024)
				for {
					n, err := client.Read(buffer)
					if err != nil {
						return
					}
					server.Write(buffer[:n/2])
					time.Sleep(200 * time.Millisecond)
					server.Write(buffer[n/2 : n])
				}
			}()
		}
	}()
	return listener.Addr().(*net.TCPAddr).Port
}

// The sniffing of an inbound connection ends its read by a deadline. In the middle of a record that
// lost the half already read, and the rest of the connection could not be decrypted.
func TestH_SniffTimeoutKeepsRecords(t *testing.T) {
	echoAddress := hStartEcho(t)
	for _, variant := range []struct{ name, inbound, outbound string }{
		{"sudoku", `"type": "sudoku", "key": "k", "disable_http_mask": true`, `"type": "sudoku", "key": "k", "http_mask": {"enabled": false}`},
		{"sudoku-http-mask", `"type": "sudoku", "key": "k"`, `"type": "sudoku", "key": "k", "http_mask": {"enabled": true}`},
		{"snell-v5", `"type": "snell", "version": 5, "psk": "0123456789abcdef"`, `"type": "snell", "version": 4, "psk": "0123456789abcdef"`},
		{"snell-v6", `"type": "snell", "version": 6, "psk": "0123456789abcdef"`, `"type": "snell", "version": 6, "psk": "0123456789abcdef"`},
	} {
		t.Run(variant.name, func(t *testing.T) {
			serverPort, mixedPort := hFreeTCPPort(t), hFreeTCPPort(t)
			hStartInteropBox(t, `{
				"log": {"disabled": true},
				"inbounds": [
					{`+variant.inbound+`, "tag": "in", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(serverPort)+`},
					{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}
				],
				"outbounds": [
					{`+variant.outbound+`, "tag": "out", "server": "127.0.0.1", "server_port": `+strconv.Itoa(hStartSplitProxy(t, serverPort))+`},
					{"type": "direct", "tag": "direct"}
				],
				"route": {"rules": [{"inbound": "in", "action": "sniff", "timeout": "100ms"}, {"inbound": "in", "outbound": "direct"}], "final": "out"}
			}`, nil)
			hEchoThroughSOCKS(t, mixedPort, echoAddress)
		})
	}
}

// A TrustTunnel stream refused every deadline, so nothing in it could be sniffed.
func TestH_TrustTunnelIsSniffed(t *testing.T) {
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("page"))
	}))
	defer site.Close()
	certPEM, keyPEM := hSelfSignedPEM(t)
	serverPort, mixedPort := hFreeTCPPort(t), hFreeTCPPort(t)
	hStartInteropBox(t, `{
		"log": {"disabled": true},
		"inbounds": [
			{"type": "trusttunnel", "tag": "in", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(serverPort)+`, "network": "tcp",
				"users": [{"username": "u", "password": "p"}],
				"tls": {"enabled": true, "alpn": ["h2"], "certificate": [`+hJuicityJSON(certPEM)+`], "key": [`+hJuicityJSON(keyPEM)+`]}},
			{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}
		],
		"outbounds": [
			{"type": "trusttunnel", "tag": "out", "server": "127.0.0.1", "server_port": `+strconv.Itoa(serverPort)+`, "username": "u", "password": "p",
				"tls": {"enabled": true, "alpn": ["h2"], "server_name": "example.com", "certificate": [`+hJuicityJSON(certPEM)+`]}},
			{"type": "direct", "tag": "direct"},
			{"type": "block", "tag": "block"}
		],
		"route": {"rules": [
			{"inbound": "in", "action": "sniff"},
			{"inbound": "in", "protocol": "http", "outbound": "direct"},
			{"inbound": "in", "outbound": "block"}
		], "final": "out"}
	}`, nil)
	proxy, err := url.Parse("socks5://127.0.0.1:" + strconv.Itoa(mixedPort))
	require.NoError(t, err)
	client := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy)}}
	defer client.CloseIdleConnections()
	response, err := client.Get(site.URL)
	require.NoError(t, err)
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	require.Equal(t, "page", string(body))
}
