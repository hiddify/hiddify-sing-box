package sstp

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"

	E "github.com/sagernet/sing/common/exceptions"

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
