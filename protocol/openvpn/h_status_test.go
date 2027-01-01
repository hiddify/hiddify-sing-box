package openvpn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	ovpn "github.com/sagernet/sing-openvpn"

	"github.com/stretchr/testify/require"
)

func hCertificate(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	content, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: content})
}

// hRefusedClient is a client the server refuses for good.
func hRefusedClient(t *testing.T) *ovpn.Client {
	t.Helper()
	client, err := ovpn.NewClient(ovpn.ClientOptions{
		Context: t.Context(),
		Mode:    ovpn.ModeTLS,
		Transport: ovpn.ClientTransportOptions{
			Remotes:  []ovpn.Remote{{Host: "127.0.0.1", Port: 1, Protocol: "tcp"}},
			Protocol: "tcp",
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, &ovpn.AuthFailedTerminalError{}
			},
		},
		TLS:            ovpn.ClientTLSOptions{CertificateAuthority: ovpn.Material{Content: hCertificate(t)}},
		Authentication: ovpn.ClientAuthenticationOptions{Username: "user", Password: "wrong"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestH_ClientEndpointStatusFailsWithTerminalError(t *testing.T) {
	for _, onDemand := range []bool{true, false} {
		client := hRefusedClient(t)
		c := &ClientEndpoint{statusUpdated: make(chan struct{}), onDemand: onDemand, client: client}
		c.state.Store(&clientState{started: true})
		require.NoError(t, adapter.StatusError(c))
		if onDemand {
			require.Equal(t, adapter.StatusReady, c.Status())
		} else {
			// Before its tunnel is configured it is connecting, not ready, so monitoring waits for it instead
			// of testing a handshake in progress.
			require.Equal(t, adapter.StatusConnecting, c.Status())
		}
		require.NoError(t, client.Start())
		require.Eventually(t, func() bool { return c.Status() == adapter.StatusFailed }, 5*time.Second, 10*time.Millisecond)
		require.ErrorContains(t, adapter.StatusError(c), "authentication failed: terminal (auth-retry none)")

		// closed by the box, it did not give up
		closed := hRefusedClient(t)
		require.NoError(t, closed.Close())
		require.NoError(t, adapter.StatusError(&ClientEndpoint{client: closed}))
	}
}
