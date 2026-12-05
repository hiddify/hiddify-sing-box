//go:build with_utls

package tls

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// hStartCamouflage serves TLS 1.3 for names, as a REALITY server's camouflage site, and returns its
// address and its self-signed certificate in PEM.
func hStartCamouflage(t *testing.T, names ...string) (string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: names[0]},
		DNSNames:              names,
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{"h2", "http/1.1"},
	})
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
				conn.(*tls.Conn).Handshake()
				io.Copy(io.Discard, conn)
			}()
		}
	}()
	return listener.Addr().String(), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// hRealityRejectedHandshake runs a REALITY handshake whose short id the server does not know, so
// the server hands it to its camouflage site, and returns the client's error.
func hRealityRejectedHandshake(t *testing.T, serverName string, destNames []string, trustDest bool) error {
	ctx := context.Background()
	dest, destPEM := hStartCamouflage(t, destNames...)
	destHost, destPort, err := net.SplitHostPort(dest)
	require.NoError(t, err)
	port, err := net.LookupPort("tcp", destPort)
	require.NoError(t, err)

	serverConfig, err := NewRealityServer(ctx, log.NewNOPFactory().Logger(), option.InboundTLSOptions{
		Enabled:    true,
		ServerName: serverName,
		Reality: &option.InboundRealityOptions{
			Enabled: true,
			Handshake: option.InboundRealityHandshakeOptions{
				ServerOptions: option.ServerOptions{Server: destHost, ServerPort: uint16(port)},
			},
			ShortID:    []string{"0123456789abcdef"},
			PrivateKey: "UuMBgl7MXTPx9inmQp2UC7Jcnwc6XYbwDNebonM-FCc",
		},
	})
	require.NoError(t, err)
	serverConfig.(*RealityServerConfig).config.MinClientVer = []byte{26, 3, 27}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = ServerHandshake(ctx, conn, serverConfig)
	}()

	tlsOptions := option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: serverName,
		UTLS:       &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
		Reality: &option.OutboundRealityOptions{
			Enabled:   true,
			ShortID:   "fedcba9876543210", // not the server's
			PublicKey: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0",
		},
	}
	if trustDest {
		tlsOptions.Certificate = []string{destPEM}
	}
	clientConfig, err := NewRealityClient(ctx, logger.NOP(), listener.Addr().String(), tlsOptions)
	require.NoError(t, err)
	rawConn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	defer rawConn.Close()
	require.NoError(t, rawConn.SetDeadline(time.Now().Add(10*time.Second)))
	_, err = ClientHandshake(ctx, rawConn, clientConfig)
	require.Error(t, err)
	return err
}

// #2729: the camouflage site's certificate is not valid for the link's server name. The error
// must say that the server did not accept the client, not only "x509: certificate is valid for
// ..., not ...", which reads as a certificate problem of the link.
func TestH_RealityRejectedCertificateMismatch(t *testing.T) {
	err := hRealityRejectedHandshake(t, "www.example.com", []string{"other.example.net", "www.other.example.net"}, false)
	require.ErrorIs(t, err, errRealityRejected)
	require.False(t, errors.Is(err, errRealityVerificationFailed), "the handshake was aborted: the dialer must close the connection")
	require.ErrorContains(t, err, "did not accept this client")
	var x509Err x509.UnknownAuthorityError
	var hostErr x509.HostnameError
	require.True(t, errors.As(err, &x509Err) || errors.As(err, &hostErr), "the certificate error stays reachable: %v", err)
	require.True(t, hRealityAnswered(err), "key_share auto counts it as an answer")
}

// The camouflage site's certificate is valid for the server name: the handshake completes, the
// connection goes to the fallback, and the error says why.
func TestH_RealityRejectedValidCertificate(t *testing.T) {
	err := hRealityRejectedHandshake(t, "www.example.com", []string{"www.example.com"}, true)
	require.ErrorIs(t, err, errRealityVerificationFailed)
	require.ErrorIs(t, err, errRealityRejected)
	require.True(t, hRealityAnswered(err))
}

// The x509 error of a mismatched name is kept in the message.
func TestH_RealityRejectedNameMismatchMessage(t *testing.T) {
	err := hRealityRejectedHandshake(t, "www.example.com", []string{"other.example.net"}, true)
	require.ErrorIs(t, err, errRealityRejected)
	var hostErr x509.HostnameError
	require.ErrorAs(t, err, &hostErr)
	require.ErrorContains(t, err, "x509: certificate is valid for other.example.net, not www.example.com")
	t.Log(err)
}

// A man in the middle answering with its own certificate must not start the key share test.
func TestH_RealityKeyShareAutoRejectedCertificate(t *testing.T) {
	ctx := context.Background()
	auto := &realityKeyShareAuto{}
	err := hRealityRejectedHandshake(t, "www.example.com", []string{"other.example.net"}, false)
	for i := 0; i < 5; i++ {
		hReport(auto, err)
	}
	require.False(t, auto.useClassical(ctx), "a camouflage answer does not start the test")
	require.False(t, auto.tested)
}
