package openconnect

import (
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

// errPinMismatch is why a pinned server certificate is refused, in the words the app knows from the
// OpenVPN and SSTP clients.
var errPinMismatch = errors.New("peer fingerprint mismatch: it is not the trusted one")

// pinError ends the client, which otherwise tries again for ever: only the user can answer it.
type pinError struct{ error }

func (e pinError) Unwrap() error  { return e.error }
func (e pinError) Terminal() bool { return true }

// pinnedTLSConfig is config that accepts the server certificates of pins (`peer_fingerprint`) and no
// other. The library checks its PeerFingerprints too, but then its error does not have the certificate:
// a server that changed its key was an error without the new fingerprint, and the user could not be
// asked to trust it.
func pinnedTLSConfig(config *tls.Config, pins []string) (*tls.Config, error) {
	if len(pins) == 0 {
		return config, nil
	}
	pins = slices.Clone(pins)
	for i, pin := range pins {
		kind, value, hasKind := strings.Cut(pin, ":")
		if !hasKind {
			kind, value = "", pin
		}
		var valid bool
		if kind == "pin-sha256" {
			// written without its padding, or its first characters, too
			digits := strings.TrimRight(value, "=")
			valid = len(value) >= 4 && len(value) <= base64.StdEncoding.EncodedLen(sha256.Size) && len(value)-len(digits) <= 1 &&
				strings.Trim(digits, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/") == ""
		} else if size, known := map[string]int{"": sha1.Size, "sha1": sha1.Size, "sha256": sha256.Size}[kind]; known {
			// openconnect takes the first digits of a hash too, four at least
			valid = len(value) >= 4 && len(value) <= 2*size && strings.Trim(value, "0123456789abcdefABCDEF") == ""
			pins[i] = strings.ToLower(pin)
		}
		if !valid {
			return nil, E.New("invalid server certificate fingerprint: ", pin)
		}
	}
	if config == nil {
		config = new(tls.Config)
	}
	config = config.Clone()
	config.InsecureSkipVerify = true // the pin stands in place of the authority
	config.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) > 0 && matchesPin(state.PeerCertificates[0], pins) {
			return nil
		}
		return pinError{&tls.CertificateVerificationError{UnverifiedCertificates: state.PeerCertificates, Err: errPinMismatch}}
	}
	return config, nil
}

func matchesPin(certificate *x509.Certificate, pins []string) bool {
	certificateSHA1, keySHA1 := sha1.Sum(certificate.Raw), sha1.Sum(certificate.RawSubjectPublicKeyInfo)
	keySHA256 := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
	forms := []string{
		hex.EncodeToString(certificateSHA1[:]),
		"sha1:" + hex.EncodeToString(keySHA1[:]),
		"sha256:" + hex.EncodeToString(keySHA256[:]),
		"pin-sha256:" + base64.StdEncoding.EncodeToString(keySHA256[:]),
	}
	return slices.ContainsFunc(pins, func(pin string) bool {
		return slices.ContainsFunc(forms, func(form string) bool { return strings.HasPrefix(form, pin) })
	})
}
