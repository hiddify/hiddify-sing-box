package masque

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"testing"
	"time"

	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestH_IsServerWithoutMASQUE(t *testing.T) {
	badRequest := statusFromResponse(&http.Response{StatusCode: http.StatusBadRequest}, errors.New("connect-ip: server responded with 400"))
	require.True(t, IsServerWithoutMASQUE(fmt.Errorf("failed to dial connect-ip: %w", badRequest)))
	require.True(t, IsServerWithoutMASQUE(fmt.Errorf("handshake: %w", x509.CertificateInvalidError{Reason: 10, Detail: "remote endpoint has a different public key than what we trust in config.json"})))
	require.True(t, IsServerWithoutMASQUE(x509.CertificateInvalidError{Reason: x509.NotAuthorizedToSign, Detail: "remote endpoint's public key matches none of certificate_public_key_sha256"}))
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusBadGateway} {
		require.False(t, IsServerWithoutMASQUE(&StatusError{Status: status, Text: http.StatusText(status)}), status)
	}
	require.False(t, IsServerWithoutMASQUE(x509.CertificateInvalidError{Reason: x509.Expired}))
	require.False(t, IsServerWithoutMASQUE(errors.New("dial udp 162.159.198.2:443: i/o timeout")))
	require.False(t, IsServerWithoutMASQUE(nil))
}

// hRetryTunnel is a tunnel in mode with an endpoint callback that records what it is told.
func hRetryTunnel(t *testing.T, legs *hLegs, mode string, retries int) (*Tunnel, *[]net.Addr, *[]net.Addr) {
	tunnel := hAutoTunnel(t, legs)
	tunnel.options.Mode = mode
	tunnel.options.RefusedRetries = retries
	var connected, asked []net.Addr
	tunnel.SetFailover(func(endpoint net.Addr, http2 bool, elapsed time.Duration) {
		connected = append(connected, endpoint)
	}, func(failed net.Addr, http2 bool) net.Addr {
		asked = append(asked, failed)
		return nil
	})
	return tunnel, &connected, &asked
}

// A server without MASQUE (400) is connected to again at once, on a new connection; the endpoint
// is charged nothing for the 400s before the success.
func TestH_ConnectRetriesServerWithoutMASQUE(t *testing.T) {
	for _, mode := range []string{ModeHTTP2, ModeHTTP3} {
		http2 := mode == ModeHTTP2
		legs := &hLegs{behavior: map[bool]string{http2: "ok"}, badRequests: map[bool]int{http2: 2}}
		tunnel, connected, asked := hRetryTunnel(t, legs, mode, 0)
		start := time.Now()
		conn, err := tunnel.connect(tunnel.ctx)
		require.NoError(t, err, mode)
		require.Equal(t, http2, conn.http2)
		require.Less(t, time.Since(start), time.Second, "no wait between the tries")
		require.Equal(t, []bool{http2, http2, http2}, legs.reset())
		require.Len(t, *connected, 1)
		require.Empty(t, *asked)
		require.Zero(t, tunnel.failures[http2])
	}
}

// 400 every time: 1+refused_retries tries, counted as one failure of the endpoint.
func TestH_ConnectRetriesLimit(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{true: "bad-request"}}
	tunnel, connected, _ := hRetryTunnel(t, legs, ModeHTTP2, 0)
	_, err := tunnel.connect(tunnel.ctx)
	require.True(t, IsServerWithoutMASQUE(err))
	require.Len(t, legs.reset(), 1+DefaultRefusedRetries)
	require.Equal(t, 1, tunnel.failures[true])
	require.Empty(t, *connected)

	tunnel.options.RefusedRetries = 5
	tunnel.failures[true] = 0
	_, err = tunnel.connect(tunnel.ctx)
	require.Error(t, err)
	require.Len(t, legs.reset(), 6)
	require.Equal(t, 1, tunnel.failures[true])
}

// refused_retries below 0 turns the retries off.
func TestH_ConnectRetriesOff(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{true: "ok"}, badRequests: map[bool]int{true: 1}}
	tunnel, _, _ := hRetryTunnel(t, legs, ModeHTTP2, -1)
	_, err := tunnel.connect(tunnel.ctx)
	require.True(t, IsServerWithoutMASQUE(err))
	require.Len(t, legs.reset(), 1)
}

// Another error (a refusal, a timeout) is not retried: it waits the backoff as before.
func TestH_ConnectRetriesOnlyServerWithoutMASQUE(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{true: "fail"}}
	tunnel, _, _ := hRetryTunnel(t, legs, ModeHTTP2, 0)
	_, err := tunnel.connect(tunnel.ctx)
	require.Error(t, err)
	require.Len(t, legs.reset(), 1)
}

// In auto, the HTTP/2 leg is retried too, and wins without failing over.
func TestH_ConnectRetriesAuto(t *testing.T) {
	legs := &hLegs{behavior: map[bool]string{false: "fail", true: "ok"}, badRequests: map[bool]int{true: 3}}
	tunnel, connected, asked := hRetryTunnel(t, legs, ModeAuto, 0)
	conn, err := tunnel.connect(tunnel.ctx)
	require.NoError(t, err)
	require.True(t, conn.http2)
	require.Equal(t, []bool{false, true, true, true, true}, legs.reset())
	require.Len(t, *connected, 1)
	require.Empty(t, *asked)
}

// Some servers without MASQUE end the TLS handshake of HTTP/2 with an alert, as they have no certificate
// for the name. Another alert, or one over HTTP/3, is not theirs.
func TestH_ConnectRetriesRefusedHandshake(t *testing.T) {
	for alert, refused := range map[byte]bool{40: true /* handshake_failure */, 80: false /* internal_error */} {
		listener, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		defer listener.Close()
		go func() {
			for {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				conn.Read(make([]byte, 4096))
				conn.Write([]byte{21, 3, 3, 0, 2, 2, alert})
				conn.Close()
			}
		}()
		_, _, _, _, err = ConnectTunnel(t.Context(), N.SystemDialer, hClientTLS(t), DefaultQuicConfig(0, 0), DefaultConnectURI, listener.Addr().(*net.TCPAddr), true)
		require.Error(t, err)
		require.Equal(t, refused, IsServerWithoutMASQUE(err), "%v", err)
	}
}
