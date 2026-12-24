//go:build with_utls

package tls

import (
	stdtls "crypto/tls"
	"net"
	"net/http/httptest"
	"testing"

	utls "github.com/metacubex/utls"
	"github.com/stretchr/testify/require"
)

// Firefox offers a key share for X25519MLKEM768, X25519 and P-256, and the server takes any of them.
// uTLS kept the private key of one classical share only: with a server on P-256 the firefox
// fingerprint failed with "invalid server key share".
func TestH_FirefoxKeyShares(t *testing.T) {
	for _, curve := range []stdtls.CurveID{stdtls.X25519MLKEM768, stdtls.X25519, stdtls.CurveP256} {
		server := httptest.NewUnstartedServer(nil)
		server.TLS = &stdtls.Config{CurvePreferences: []stdtls.CurveID{curve}, MinVersion: stdtls.VersionTLS13}
		server.StartTLS()
		conn, err := net.Dial("tcp", server.Listener.Addr().String())
		require.NoError(t, err)
		client := utls.UClient(conn, &utls.Config{InsecureSkipVerify: true}, utls.HelloFirefox_Auto)
		require.NoError(t, client.Handshake(), curve)
		client.Close()
		server.Close()
	}
}
