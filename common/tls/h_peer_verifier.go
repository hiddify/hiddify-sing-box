package tls

import (
	"crypto/x509"

	E "github.com/sagernet/sing/common/exceptions"
)

// HSetPeerCertificateVerifier makes config accept a server by verify alone: the usual check of
// the certificate chain and of the server name is off, and verify gets the certificates as the
// server sent them, leaf first. It is for a pin that the TLS options cannot express, such as
// Juicity's hash of the whole chain. //H
//
// It works for the Go TLS client, with or without ECH, which is what QUIC protocols use. uTLS,
// REALITY and the system engines return an error.
func HSetPeerCertificateVerifier(config Config, verify func(rawCerts [][]byte) error) error {
	switch c := config.(type) {
	case *STDClientConfig:
		c.verifyServerName = false // disable_sni would put its own name check back in SetServerName
		c.config.InsecureSkipVerify = true
		c.config.VerifyConnection = nil
		c.config.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
			return verify(rawCerts)
		}
		return nil
	case *ECHClientConfig:
		return HSetPeerCertificateVerifier(c.ECHCapableConfig, verify)
	default:
		return E.New("a pinned certificate chain needs the Go TLS client: remove utls, reality and engine from tls")
	}
}
