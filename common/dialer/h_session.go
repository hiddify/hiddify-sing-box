package dialer

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// NewSession is dialer for an outbound that carries many connections over one session. The session
// is dialed in the context of the first connection that needs it, which the router marks as a user's
// own: a selector in the outbound's detour then left the session alone when another node was chosen,
// and the outbound went on through the old one for as long as the session lived. From
// Leadaxe/sing-box-lx SPEC 152; upstream does the same for mux, anytls, ssh and snell.
func NewSession(dialer N.Dialer) N.Dialer {
	return &sessionDialer{dialer}
}

type sessionDialer struct {
	N.Dialer
}

func (d *sessionDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return d.Dialer.DialContext(adapter.ContextForMultiplexSession(ctx), network, destination)
}

func (d *sessionDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return d.Dialer.ListenPacket(adapter.ContextForMultiplexSession(ctx), destination)
}

func (d *sessionDialer) Upstream() any {
	return d.Dialer
}
