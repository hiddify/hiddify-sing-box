//go:build with_sstp

package main

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// startTLSEndingProxy ends the TLS and forwards the plain stream, as HAProxy or nginx does.
func startTLSEndingProxy(t *testing.T, certificates vpnCertificateBundle, serverPort uint16) uint16 {
	t.Helper()
	certificate, err := tls.LoadX509KeyPair(certificates.serverCertPath, certificates.serverKeyPath)
	require.NoError(t, err)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{certificate}})
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				upstream, err := net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(serverPort))))
				if err != nil {
					return
				}
				defer upstream.Close()
				go func() {
					io.Copy(upstream, conn)
					upstream.Close()
				}()
				io.Copy(conn, upstream)
			}()
		}
	}()
	return uint16(listener.Addr().(*net.TCPAddr).Port)
}

func TestH_SSTPPathAndPlainServer(t *testing.T) {
	certificates := createVPNCertificateBundle(t)
	for _, testCase := range []struct {
		name  string
		path  string
		plain bool
	}{
		{"Path", "/secret/sstp", false},
		{"PlainServer", "", true},
		{"PathAndPlainServer", "/secret/sstp", true},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			server, client := sstpEndpointOptions(t, certificates)
			server.Path, client.Path = testCase.path, testCase.path
			scheme := "https"
			if testCase.plain {
				scheme = "http"
				server.TLS = &option.InboundTLSOptions{}
				client.ServerPort = startTLSEndingProxy(t, certificates, server.ListenPort)
			}
			startInstance(t, sstpServerInstanceOptions(server))
			proxyPort := reserveLoopbackTCPPort(t)
			endpoint := startSSTPClient(t, sstpClientInstanceOptions(client, proxyPort))
			waitForSSTPTunnel(t, endpoint, func(info *adapter.VPNTunnelInfo) bool {
				return info != nil && len(info.IPv4) > 0
			})
			testSuitVPN(t, proxyPort, reserveEchoPort(t), "10.88.0.1")

			request, err := http.NewRequest("SSTP_DUPLEX_POST", scheme+"://127.0.0.1:"+strconv.Itoa(int(server.ListenPort))+"/other", nil)
			require.NoError(t, err)
			transport := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
			defer transport.CloseIdleConnections()
			response, err := transport.RoundTrip(request)
			require.NoError(t, err)
			response.Body.Close()
			require.Equal(t, http.StatusNotFound, response.StatusCode)
		})
	}
}

func TestH_SSTPServerWithoutTLSIsExplicit(t *testing.T) {
	certificates := createVPNCertificateBundle(t)
	for name, tlsOptions := range map[string]*option.InboundTLSOptions{
		"missing":           nil,
		"enabled forgotten": {CertificatePath: certificates.serverCertPath, KeyPath: certificates.serverKeyPath},
	} {
		t.Run(name, func(t *testing.T) {
			server, _ := sstpEndpointOptions(t, certificates)
			server.TLS = tlsOptions
			server.Address = []netip.Prefix{netip.MustParsePrefix("10.88.0.1/24")}
			_, err := include.EndpointRegistry().Create(t.Context(), nil, log.NewNOPFactory().Logger(), "sstp", C.TypeSSTPServer, &server)
			require.ErrorIs(t, err, C.ErrTLSRequired)
		})
	}
}
