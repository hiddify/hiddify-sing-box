//go:build with_quic

package http

import (
	"context"
	stdtls "crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/sagernet/quic-go/http3"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
)

func TestH_SilentHTTP3ProxyEndsDial(t *testing.T) {
	hShortHandshake(t)
	certSource := httptest.NewTLSServer(http.NotFoundHandler()) // only for its certificate
	certificates := certSource.TLS.Certificates
	certSource.Close()
	packetConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer packetConn.Close()
	server := &http3.Server{
		TLSConfig: http3.ConfigureTLSConfig(&stdtls.Config{Certificates: certificates}),
		Handler:   http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) { <-request.Context().Done() }),
	}
	go server.Serve(packetConn)
	defer server.Close()
	address := packetConn.LocalAddr().String()
	tlsConfig, err := tls.NewSTDClient(context.Background(), log.NewNOPFactory().Logger(), address, option.OutboundTLSOptions{
		Enabled: true, ServerName: "example.com", Insecure: true, ALPN: []string{http3.NextProtoH3},
	})
	if err != nil {
		t.Fatal(err)
	}
	client, err := newHTTP3Client(ClientOptions{Server: M.ParseSocksaddr(address), TLSConfig: tlsConfig}, "", &atomic.Bool{})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	hRequireHandshakeTimeout(t, func() (net.Conn, error) {
		return client.DialContext(context.Background(), M.ParseSocksaddrHostPort("example.com", 443))
	})
}
