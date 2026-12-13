package masque

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"github.com/stretchr/testify/require"
)

// hClientTLS is a MASQUE client TLS config that accepts any server key, for local servers.
func hClientTLS(t *testing.T) aTLS.Config {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	cert, err := GenerateCert(key, &key.PublicKey)
	require.NoError(t, err)
	config, err := boxTLS.NewMASQUEClient(context.Background(), log.NewNOPFactory().Logger(), "consumer-masque.cloudflareclient.com", cert, key, &key.PublicKey, option.MASQUEOutboundTLSOptions{Insecure: true}, nil)
	require.NoError(t, err)
	return config
}

// hServerCertificate is a self-signed certificate for local servers.
func hServerCertificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	chain, err := GenerateCert(key, &key.PublicKey)
	require.NoError(t, err)
	_, err = x509.ParseCertificate(chain[0])
	require.NoError(t, err)
	return tls.Certificate{Certificate: chain, PrivateKey: key}
}

// hStatusH2Server answers every CONNECT-IP over HTTP/2 with status.
func hStatusH2Server(t *testing.T, status int) *net.TCPAddr {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.Listener.Addr().(*net.TCPAddr)
}

// hStatusH3Server answers every CONNECT-IP over HTTP/3 with status.
func hStatusH3Server(t *testing.T, status int) *net.UDPAddr {
	t.Helper()
	packetConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	listener, err := quic.ListenEarly(packetConn, &tls.Config{
		Certificates: []tls.Certificate{hServerCertificate(t)},
		NextProtos:   []string{http3.NextProtoH3},
	}, &quic.Config{EnableDatagrams: true})
	require.NoError(t, err)
	server := &http3.Server{
		EnableDatagrams: true,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(status)
		}),
	}
	go server.ServeListener(listener)
	t.Cleanup(func() {
		server.Close()
		listener.Close()
		packetConn.Close()
	})
	return packetConn.LocalAddr().(*net.UDPAddr)
}

// A server that refuses CONNECT-IP with 401 or 403 is a rejection of the device, over HTTP/2 and
// HTTP/3: connect-ip-go kept the status only in its error text, so IsRejected never saw it. The
// old text stays in the error.
func TestH_ConnectTunnelKeepsStatus(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusUnauthorized, http.StatusBadRequest} {
		for _, http2 := range []bool{true, false} {
			var endpoint net.Addr
			if http2 {
				endpoint = hStatusH2Server(t, status)
			} else {
				endpoint = hStatusH3Server(t, status)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_, _, _, _, err := ConnectTunnel(ctx, N.SystemDialer, hClientTLS(t), DefaultQuicConfig(0, 0), DefaultConnectURI, endpoint, http2)
			cancel()
			require.Error(t, err)
			require.ErrorContains(t, err, "server responded with")
			var statusError *StatusError
			require.True(t, errors.As(err, &statusError), "http2=%v: %v", http2, err)
			require.Equal(t, status, statusError.Status)
			rejected := status == http.StatusForbidden || status == http.StatusUnauthorized
			require.Equal(t, rejected, IsRejected(err), "http2=%v status=%d: %v", http2, status, err)
		}
	}
}

// statusFromResponse wraps only an error that came with an answer.
func TestH_StatusFromResponse(t *testing.T) {
	require.NoError(t, statusFromResponse(&http.Response{StatusCode: http.StatusOK}, nil))
	plain := errors.New("connect-ip: failed to read response: EOF")
	require.Same(t, plain, statusFromResponse(nil, plain))
	err := statusFromResponse(&http.Response{StatusCode: http.StatusForbidden}, errors.New("connect-ip: server responded with 403"))
	require.True(t, IsRejected(err))
	require.Equal(t, "connect-ip: server responded with 403 (403 Forbidden)", err.Error())
}
