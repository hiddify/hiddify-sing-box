package openconnect

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-openconnect"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

// The client says why it cannot connect, in the words of the OpenVPN client, which the app reads:
//
//   - "authentication failed: ..." when the server refuses the user name and password, or asks for
//     them and the endpoint has none. The library does not fail then: it waits, for ever, for an
//     answer to the server's form (the pending challenge). A form that these two do not answer (a
//     one-time code, a group, a browser) says "authentication failed: dynamic challenge required",
//     and so does a server that refuses the first request, before it could see them.
//   - "peer-fingerprint AB:CD:..." when the server certificate is not trusted: the SHA-256 of its
//     public key, which `"tls": {"peer_fingerprint": "sha256:<hex>"}` pins in place of the authority.
//
// As the SSTP and OpenVPN clients, it is connecting until its tunnel is up, unless it is on demand:
// while it said ready, monitoring tested it at once, and a working tunnel was shown as failed.

var _ adapter.StatusErrorer = (*Endpoint)(nil)

// Status is failed while the client cannot connect until the user acts; connecting, then ready
// (reconnecting after a loss); always ready for an on-demand one, which is not connected while idle.
func (e *Endpoint) Status() adapter.Status {
	if e.StatusError() != nil {
		return adapter.StatusFailed
	}
	if e.onDemand {
		return adapter.StatusReady
	}
	return e.tracker.Status(e.ready() && e.client.Ready())
}

// StatusError is the error that stops the client until the user acts; nil while there is none.
func (e *Endpoint) StatusError() error {
	if err := e.client.Status().TerminalError; err != nil && !errors.Is(err, openconnect.ErrClientClosed) {
		return E.New(terminalErrorText(err))
	}
	if challenge := e.client.PendingAuthChallenge(); challenge != nil {
		return challengeError(challenge, e.clientOptions.Username, e.clientOptions.Password, e.answered.Load())
	}
	return nil
}

// tunnelReady asks monitoring for a new test once the tunnel being configured carries packets: the
// ones made while it was connecting failed. The client is ready only after the configuration.
func (e *Endpoint) tunnelReady(reason openconnect.TunnelConfigurationEventReason) {
	if reason != openconnect.TunnelConfigurationEventInitial && reason != openconnect.TunnelConfigurationEventReestablishment {
		return
	}
	e.answered.Store(false)
	monitor := monitoring.Get(e.loopContext)
	if e.onDemand || monitor == nil {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(e.loopContext, C.TCPTimeout)
		defer cancel()
		if e.client.WaitReady(ctx) == nil {
			monitor.TestNow(e.Tag())
		}
	}()
}

// completeAuthChallenge gives the user's answer to the login that waits for it.
func (e *Endpoint) completeAuthChallenge(challengeID string, response openconnect.AuthResponse) error {
	e.answerAccess.Lock()
	defer e.answerAccess.Unlock()
	pending := e.client.PendingAuthChallenge()
	code := pending != nil && pending.ID == challengeID && !e.answered.Load() &&
		asksForCode(pending, e.clientOptions.Username, e.clientOptions.Password)
	if code {
		e.answered.Store(true) // before the server can answer with its next form
	}
	err := e.client.CompleteAuthChallenge(challengeID, response)
	if err != nil && code {
		e.answered.Store(false)
	}
	return authChallengeError(err)
}

// challengeError is what a form the server waits for an answer to means for a client configured
// with username and password. answered: the user gave a code in this login already (asksForCode), so the
// server took the password, and a form with an error is about that code, not the password.
func challengeError(challenge *openconnect.AuthChallenge, username string, password string, answered bool) error {
	if challenge.Browser != nil {
		return otherChallengeError(challenge, "sign in with a browser")
	}
	if !answered {
		if err := credentialsError(challenge, username, password); err != nil {
			return err
		}
	}
	var fields []openconnect.AuthFormField
	if challenge.Form != nil {
		fields = challenge.Form.Fields
	}
	return otherChallengeError(challenge, strings.Join(common.Map(fields, describeField), ", "))
}

// asksForCode reports a form for something the server wants after the user name and password it took, or
// along with them: a field nothing filled in. A choice, such as the group, may come before them.
func asksForCode(challenge *openconnect.AuthChallenge, username string, password string) bool {
	if challenge.Form == nil || credentialsError(challenge, username, password) != nil {
		return false
	}
	var text, code, passwordFilled bool
	for _, field := range challenge.Form.Fields {
		switch field.Kind {
		case openconnect.AuthFormFieldText:
			text = text || field.Value == ""
		case openconnect.AuthFormFieldPassword:
			code = code || field.Value == ""
			passwordFilled = passwordFilled || field.Value != ""
		}
	}
	return code || text && !passwordFilled
}

// credentialsError is the error of a form that a user name and password answer: the server refused those of
// the config, or it has none. Nil for a form that asks for something else.
func credentialsError(challenge *openconnect.AuthChallenge, username string, password string) error {
	if challenge.Form == nil {
		return nil
	}
	fields := challenge.Form.Fields
	var hasText, hasPassword, usernameFilled, passwordFilled bool
	for _, field := range fields {
		switch field.Kind {
		case openconnect.AuthFormFieldText:
			hasText = true
			usernameFilled = usernameFilled || username != "" && field.Value == username
		case openconnect.AuthFormFieldPassword:
			hasPassword = true
			passwordFilled = passwordFilled || field.Value != ""
		}
	}
	switch {
	case passwordFilled:
		// the password is in the form, with an empty field for something else
	case hasPassword && password == "", hasText && username == "":
		return E.New("authentication failed: the server asks for a user name and password")
	case hasPassword && challenge.Error != "":
		return E.New("authentication failed: ", challenge.Error)
	case hasPassword && usernameFilled:
		// the first form again: the library drops a password the server answers with 401 or 403
		// and starts over, without the error
		return E.New("authentication failed: the server refused the user name and password")
	}
	return nil
}

func otherChallengeError(challenge *openconnect.AuthChallenge, asks string) error {
	for _, text := range []string{challenge.Error, challenge.Message} {
		if text != "" {
			asks = strings.TrimSuffix(text+" ("+asks+")", " ()")
			break
		}
	}
	return E.New("authentication failed: dynamic challenge required: ", asks)
}

// describeField names a field of a form, with its choices: they are the values of `auth_group`.
func describeField(field openconnect.AuthFormField) string {
	name := strings.TrimRight(strings.TrimSpace(field.Label), ": ")
	if name == "" {
		name = field.Name
	}
	if len(field.Options) > 0 {
		name += ": " + strings.Join(common.Map(field.Options, func(choice openconnect.AuthFormChoice) string {
			if choice.Label != "" {
				return choice.Label
			}
			return choice.Value
		}), " / ")
	}
	return name
}

// terminalErrorText is the text of the error the client gave up with.
func terminalErrorText(err error) string {
	if certificate, reason := untrustedCertificate(err); certificate != nil {
		sum := sha256.Sum256(certificate.RawSubjectPublicKeyInfo)
		return E.New("server certificate not trusted: ", reason, "; to trust it: peer-fingerprint ", fingerprintDirective(sum[:])).Error()
	}
	text := err.Error()
	if errors.Is(err, openconnect.ErrAuthenticationFailed) {
		if strings.Contains(text, "certificate") {
			// a client certificate is missing or refused: another password does not answer that
			return "authentication failed: dynamic challenge required: " + text
		}
		if strings.Contains(text, "initialization rejected") {
			// the first request, which has no user name and password yet, so others do not answer it
			return "authentication failed: dynamic challenge required: the server refused before the sign-in, check its address and camouflage secret: " + text
		}
		if !strings.Contains(text, openconnect.ErrAuthenticationFailed.Error()) {
			return openconnect.ErrAuthenticationFailed.Error() + ": " + text
		}
	}
	return text
}

// untrustedCertificate is the server certificate err refuses, and why; nil when err is another.
func untrustedCertificate(err error) (*x509.Certificate, error) {
	var verification *tls.CertificateVerificationError
	if errors.As(err, &verification) && len(verification.UnverifiedCertificates) > 0 {
		return verification.UnverifiedCertificates[0], verification.Err
	}
	return nil, nil
}

// fingerprintDirective writes a SHA-256 as upper case byte pairs separated by colons.
func fingerprintDirective(sum []byte) string {
	pairs := make([]string, len(sum))
	for i := range sum {
		pairs[i] = strings.ToUpper(hex.EncodeToString(sum[i : i+1]))
	}
	return strings.Join(pairs, ":")
}
