package sstp

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-sstp"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"github.com/stretchr/testify/require"
)

func TestH_UntrustedCertificateCarriesFingerprint(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("leaf")}
	err := E.Cause(&tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{cert}, Err: x509.UnknownAuthorityError{}}, "TLS handshake")
	got := untrustedCertificateError(err)
	require.Error(t, got)
	sum := sha256.Sum256(cert.Raw)
	require.Contains(t, got.Error(), "peer-fingerprint "+fingerprintDirective(sum[:]))
	require.Nil(t, untrustedCertificateError(errors.New("connection refused")), "a network failure is retried, not asked")
}

func TestH_PinnedMismatchCarriesFingerprint(t *testing.T) {
	err := errors.New("TLS handshake: unrecognized peer certificate: sha256 DuZl+QCpwrJ6DaBEusLF7IzoqyujvJa/ImXSeBPSE2M=, public key sha256 AAAA")
	got := untrustedCertificateError(err)
	require.Error(t, got)
	require.Contains(t, got.Error(), "peer fingerprint mismatch")
	require.Contains(t, got.Error(), "peer-fingerprint 0E:E6:65:F9:00:A9")
}

// A client that still connects says so: monitoring tested it at once while it said ready, and a
// tunnel that came up a moment later was shown as failed until the next test.
func TestH_SSTPIsConnectingUntilTheTunnelIsUp(t *testing.T) {
	client, err := sstp.NewClient(sstp.ClientOptions{
		Context: t.Context(), Logger: logger.NOP(), Server: M.ParseSocksaddr("127.0.0.1:443"), Dialer: N.SystemDialer, TLS: noTLS{},
		Username: "u", Password: "p", OnTunnelConfiguration: func(sstp.TunnelConfiguration) error { return nil },
	})
	require.NoError(t, err)
	require.Equal(t, adapter.StatusConnecting, (&ClientEndpoint{client: client}).Status())
	require.Equal(t, adapter.StatusReady, (&ClientEndpoint{client: client, onDemand: true}).Status(), "idle, and connected by the first dial")
}

type noTLS struct{ aTLS.Config }

func (noTLS) ServerName() string { return "" }
