package masque

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
)

// StatusError is a CONNECT-IP request the server answered with another status than 200.
type StatusError struct {
	Status int
	Text   string
	// Err is connect-ip-go's error for the answer ("connect-ip: server responded with 403"); nil
	// for a 2xx answer other than 200.
	Err error
}

func (e *StatusError) Error() string {
	if e.Err != nil {
		return e.Err.Error() + " (" + e.Text + ")"
	}
	return "tunnel connection failed: " + e.Text
}

func (e *StatusError) Unwrap() error {
	return e.Err
}

// statusFromResponse keeps the status of a CONNECT-IP answer that connect-ip-go turned into an
// error. connect-ip-go returns the answer next to an error that has the status only in its text,
// so a 401 or 403 was never seen as a rejection (IsRejected), nor a 400 as a server without
// MASQUE (IsServerWithoutMASQUE). An error without an answer is returned as is.
func statusFromResponse(rsp *http.Response, err error) error {
	if err == nil || rsp == nil {
		return err
	}
	text := rsp.Status
	if text == "" {
		text = strconv.Itoa(rsp.StatusCode) + " " + http.StatusText(rsp.StatusCode)
	}
	return &StatusError{Status: rsp.StatusCode, Text: text, Err: err}
}

// rejectedAlerts are the TLS alerts a server sends when it does not accept the client's
// certificate: Cloudflare's edge answers a key it has not enrolled with "unknown certificate",
// over HTTP/2 as "remote error: tls: unknown certificate" and over HTTP/3 as "CRYPTO_ERROR 0x12e
// (remote): tls: unknown certificate".
var rejectedAlerts = []string{
	"tls: unknown certificate",
	"tls: bad certificate",
	"tls: certificate required",
	"tls: certificate unknown",
	"tls: unknown certificate authority",
	"tls: access denied",
	"tls: certificate revoked",
}

// IsRejected reports a connect the server refused because of the device: a TLS alert about the
// client's certificate from the remote side (not a local check of the server's), or a 401/403
// answer to the CONNECT-IP request. A network failure is not a rejection.
func IsRejected(err error) bool {
	if err == nil {
		return false
	}
	var status *StatusError
	if errors.As(err, &status) {
		return status.Status == http.StatusUnauthorized || status.Status == http.StatusForbidden
	}
	message := err.Error()
	if !strings.Contains(message, "remote error") && !strings.Contains(message, "(remote)") {
		return false
	}
	for _, alert := range rejectedAlerts {
		if strings.Contains(message, alert) {
			return true
		}
	}
	return false
}
