package masque

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"strings"
	"time"
)

// DefaultRefusedRetries is how many times a connect is made again at once when the server that
// answered has no MASQUE (see IsServerWithoutMASQUE), when refused_retries is 0: four tries in
// all, as Aether's CONNECT_IP_TRIES.
const DefaultRefusedRetries = 3

// IsServerWithoutMASQUE reports a connect that reached a server that does not serve MASQUE:
// Cloudflare answers about one connection in four on an anycast address from a server that
// refuses CONNECT-IP with 400, that ends the TLS handshake of HTTP/2 because it has no certificate for
// the name (found by GFW-knocker/Xray-core d977776bb97f), or that presents another key than the MASQUE
// edge's. A new connection likely reaches another server behind the same address. The key is checked on
// every try, so a retry never accepts a wrong one.
func IsServerWithoutMASQUE(err error) bool {
	if err == nil {
		return false
	}
	var status *StatusError
	if errors.As(err, &status) {
		return status.Status == http.StatusBadRequest
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) {
		// the pin of common/tls (NewMASQUEClient, certificate_public_key_sha256)
		return strings.HasPrefix(invalid.Detail, "remote endpoint")
	}
	var remote *net.OpError // what crypto/tls and uTLS make of an alert, whose type neither exports
	if errors.As(err, &remote) {
		return remote.Op == "remote error" && remote.Err != nil && remote.Err.Error() == "tls: handshake failure"
	}
	return false
}

// refusedRetries is the number of extra tries of a connect to a server without MASQUE.
func (e *Tunnel) refusedRetries() int {
	switch {
	case e.options.RefusedRetries < 0:
		return 0
	case e.options.RefusedRetries == 0:
		return DefaultRefusedRetries
	}
	return e.options.RefusedRetries
}

// connectLegRetrying is connectLeg, made again at once on a new connection, up to RefusedRetries
// times, while the server that answered has no MASQUE. Only the last try counts for the endpoint
// (its score and the failover): the caller reports it once, with the time that try took.
func (e *Tunnel) connectLegRetrying(ctx context.Context, http2 bool) (*connection, net.Addr, time.Duration, error) {
	retries := e.refusedRetries()
	for try := 0; ; try++ {
		start := time.Now()
		conn, endpoint, err := e.connectLeg(ctx, http2)
		if err == nil || try >= retries || ctx.Err() != nil || !IsServerWithoutMASQUE(err) {
			elapsed := time.Since(start)
			if conn != nil {
				elapsed -= conn.checked
			}
			return conn, endpoint, elapsed, err
		}
		e.logger.DebugContext(ctx, "MASQUE: server without MASQUE at ", endpoint, " (", err, "), connecting again (try ", try+2, ")")
	}
}
