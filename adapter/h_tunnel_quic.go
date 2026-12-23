package adapter

import "context"

type tunnelQUICKey struct{}

// ContextWithTunnelQUIC marks a UDP dial that carries the QUIC connection of a tunnel (the MASQUE
// handoff's handshake), not a browser's HTTP/3. An outbound that refuses QUIC so that browsers
// fall back to TCP carries it: the tunnel has no TCP to fall back to there.
func ContextWithTunnelQUIC(ctx context.Context) context.Context {
	return context.WithValue(ctx, tunnelQUICKey{}, true)
}

// IsTunnelQUIC reports whether ctx is of a dial that ContextWithTunnelQUIC marked.
func IsTunnelQUIC(ctx context.Context) bool {
	marked, _ := ctx.Value(tunnelQUICKey{}).(bool)
	return marked
}
