package decoy222

import (
	"context"
	"net"
	"strings"
	"syscall"

	"github.com/sagernet/sing/common/control"
)

type probeTTLKey struct{}

// ContextWithProbeTTL makes the TCP connections that a dialer opens with ctx send their packets, the
// SYN included, with this TTL (hop limit). The dialer takes it with ProbeDialer.
func ContextWithProbeTTL(ctx context.Context, ttl int) context.Context {
	return context.WithValue(ctx, probeTTLKey{}, ttl)
}

// IsProbe reports whether ctx is one of ContextWithProbeTTL.
func IsProbe(ctx context.Context) bool {
	return ctx.Value(probeTTLKey{}) != nil
}

// ProbeDialer is dialer with the TTL of ContextWithProbeTTL, dialer itself without one.
func ProbeDialer(ctx context.Context, dialer net.Dialer) net.Dialer {
	if ttl, isProbe := ctx.Value(probeTTLKey{}).(int); isProbe {
		dialer.Control = control.Append(dialer.Control, func(network, address string, conn syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			return setSocketTTL(conn, strings.Contains(host, ":"), ttl)
		})
	}
	return dialer
}
