package sstp

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-sstp"
	E "github.com/sagernet/sing/common/exceptions"
)

// A client that cannot connect says why, so the app can ask the user instead of showing only
// "endpoint is not ready yet": a refused user name and password (terminal in sing-sstp, it does
// not retry them), or a server certificate that is not trusted, whose SHA-256 fingerprint the error
// carries, so that a user who trusts the server anyway can pin it with `certificate_sha256` in
// place of the certificate authority. The same words as the OpenVPN client's
// ("peer-fingerprint AB:CD:..."), which the app reads.
//
// An on-demand client stays ready: it is not connected while idle. Any other one is connecting until
// its tunnel is up, as the OpenVPN client: while it said ready, monitoring tested it at once, that
// failed, and a working tunnel was shown as failed, and not used by the groups, up to the next test.

var _ adapter.StatusErrorer = (*ClientEndpoint)(nil)

// Status is failed while the client cannot connect for a reason the user can change; else connecting,
// then ready (reconnecting after a loss); always ready for an on-demand one.
func (c *ClientEndpoint) Status() adapter.Status {
	if c.StatusError() != nil {
		return adapter.StatusFailed
	}
	if c.onDemand {
		return adapter.StatusReady
	}
	return c.tracker.Status(c.client.Ready())
}

// tunnelReady asks monitoring for a new test once the tunnel being configured is up: the ones made
// while it was connecting failed. The client is ready only after the configuration it is called from.
func (c *ClientEndpoint) tunnelReady() {
	monitor := monitoring.Get(c.ctx)
	if c.onDemand || monitor == nil || c.client.Ready() {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(c.ctx, C.TCPTimeout)
		defer cancel()
		if c.client.WaitReady(ctx) == nil {
			monitor.TestNow(c.Tag())
		}
	}()
}

// StatusError is the error that stops the client until the user acts; nil while there is none.
func (c *ClientEndpoint) StatusError() error {
	status := c.client.Status()
	if status.Ready {
		return nil
	}
	if status.TerminalError != nil {
		return status.TerminalError
	}
	if c.pppoe && errors.Is(status.LastError, sstp.ErrAuthenticationFailed) {
		return status.LastError // tried again, but most likely the user has to correct it
	}
	if status.LastError != nil {
		return untrustedCertificateError(status.LastError)
	}
	return nil
}

// untrustedCertificateError is err with the fingerprint of the certificate it is about when err is
// a refused server certificate; nil for any other error (a network failure is retried, not asked).
func untrustedCertificateError(err error) error {
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) && len(verification.UnverifiedCertificates) > 0 {
		sum := sha256.Sum256(verification.UnverifiedCertificates[0].Raw)
		return E.New("server certificate not trusted: ", verification.Err.Error(), "; to trust it: peer-fingerprint ", fingerprintDirective(sum[:]))
	}
	// a pinned certificate that is not the one the server shows now: VerifyPinnedCertificate's error
	const pinned = "unrecognized peer certificate: sha256 "
	text := err.Error()
	if index := strings.Index(text, pinned); index >= 0 {
		rest := text[index+len(pinned):]
		if comma := strings.IndexByte(rest, ','); comma >= 0 {
			rest = rest[:comma]
		}
		if sum, decodeErr := base64.StdEncoding.DecodeString(strings.TrimSpace(rest)); decodeErr == nil && len(sum) == sha256.Size {
			return E.New("peer fingerprint mismatch: the server certificate is not the trusted one; to trust it: peer-fingerprint ", fingerprintDirective(sum))
		}
	}
	return nil
}

// fingerprintDirective writes a SHA-256 as upper case byte pairs separated by colons.
func fingerprintDirective(sum []byte) string {
	upper := strings.ToUpper(hex.EncodeToString(sum))
	var builder strings.Builder
	for i := 0; i+1 < len(upper); i += 2 {
		if i > 0 {
			builder.WriteByte(':')
		}
		builder.WriteString(upper[i : i+2])
	}
	return builder.String()
}
