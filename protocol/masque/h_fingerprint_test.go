//go:build with_utls

package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdTLS "crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

type hSeen struct {
	hello  *stdTLS.ClientHelloInfo
	client *x509.Certificate
}

// hTLSServer takes one TLS connection with a client certificate, as WARP's MASQUE servers do.
func hTLSServer(t *testing.T, key *ecdsa.PrivateKey) (string, chan hSeen) {
	certificate, err := masque.GenerateCert(key, &key.PublicKey)
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	seen := make(chan hSeen, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		var got hSeen
		server := stdTLS.Server(conn, &stdTLS.Config{
			Certificates: []stdTLS.Certificate{{Certificate: certificate, PrivateKey: key}},
			ClientAuth:   stdTLS.RequireAnyClientCert,
			NextProtos:   []string{"h2"},
			GetConfigForClient: func(hello *stdTLS.ClientHelloInfo) (*stdTLS.Config, error) {
				got.hello = hello
				return nil, nil
			},
		})
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		if server.Handshake() == nil {
			got.client = server.ConnectionState().PeerCertificates[0]
		}
		seen <- got
		time.Sleep(100 * time.Millisecond)
	}()
	return listener.Addr().String(), seen
}

// isGREASE reports whether hello is no Go client's: browsers begin the cipher suites with a value of RFC 8701.
func isGREASE(hello *stdTLS.ClientHelloInfo) bool {
	return hello.CipherSuites[0]&0x0f0f == 0x0a0a
}

// The fingerprint of a tunnel over HTTP/2 was Go's always. It must keep the client certificate, by which the server
// knows the device, and the pin of the server's key. A ghost mask, sniSpoof in GFW-knocker's Xray-core, works with a
// browser's only, and was refused or left the real name visible (hiddify-core#317).
func TestH_FingerprintAndGhostOverHTTP2(t *testing.T) {
	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	deviceKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	deviceCertificate, err := masque.GenerateCert(deviceKey, &deviceKey.PublicKey)
	require.NoError(t, err)

	for _, c := range []struct {
		name, options string
		pinned        *ecdsa.PrivateKey
		browser, fail bool
	}{
		{name: "go", options: `{}`, pinned: serverKey},
		{name: "unsafe", options: `{"tls":{"fingerprint":"unsafe"}}`, pinned: serverKey},
		{name: "utls", options: `{"tls":{"utls":{"enabled":true,"fingerprint":"chrome"}}}`, pinned: serverKey, browser: true},
		{name: "fingerprint", options: `{"tls":{"fingerprint":"edge"}}`, pinned: serverKey, browser: true},
		{name: "wrong key", options: `{"tls":{"fingerprint":"chrome"}}`, pinned: otherKey, browser: true, fail: true},
		{name: "ghost", options: `{"finalmask":{"tcp":[{"type":"ghost","settings":{"sni":"allowed.example.com","strict":true}}]}}`, pinned: serverKey, browser: true},
		{name: "decoy", options: `{"tls":{"fingerprint":"chrome"},"finalmask":{"tcp":[{"type":"decoy222","settings":{"mode":"strict.embed.3.allowed.example.com"}}]}}`, pinned: serverKey, browser: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			var options option.MASQUEOutboundOptions
			require.NoError(t, json.Unmarshal([]byte(c.options), &options))
			options.VHTTP = "h2"
			address, seen := hTLSServer(t, serverKey)
			logger := log.NewNOPFactory().Logger()
			config, err := tls.NewMASQUEClient(ctx, logger, "real.example.com", deviceCertificate, deviceKey, &c.pinned.PublicKey, tcpMaskFingerprint(ctx, logger, options), nil)
			require.NoError(t, err)
			config = config.Clone()
			config.SetNextProtos([]string{"h2"})
			outbound, err := dialer.New(ctx, options.DialerOptions, false)
			require.NoError(t, err)
			conn, err := outbound.DialContext(ctx, "tcp", M.ParseSocksaddr(address))
			require.NoError(t, err)
			defer conn.Close()
			client, err := config.Client(conn)
			require.NoError(t, err)
			err = client.HandshakeContext(ctx)
			require.Equal(t, c.fail, err != nil, "%v", err)
			got := <-seen
			require.Equal(t, c.browser, isGREASE(got.hello))
			require.Equal(t, "real.example.com", got.hello.ServerName)
			if !c.fail {
				require.Equal(t, "h2", client.ConnectionState().NegotiatedProtocol)
				require.True(t, deviceKey.PublicKey.Equal(got.client.PublicKey))
			}
		})
	}
}
