package ipinfo

import (
	"context"
	"crypto/tls"
	"crypto/x509"

	"github.com/sagernet/sing/common/ntp"
)

// RootPool gives the certificates the box of ctx trusts, nil for the system's. The adapter package,
// which imports this one, sets it.
var RootPool = func(ctx context.Context) *x509.CertPool { return nil }

// tlsConfig checks a provider's certificate as the box checks its own: an old Android does not know
// the issuers most of them use.
func tlsConfig(ctx context.Context) *tls.Config {
	return &tls.Config{RootCAs: RootPool(ctx), Time: ntp.TimeFuncFromContext(ctx)}
}
