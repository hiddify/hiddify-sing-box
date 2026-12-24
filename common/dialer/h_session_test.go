package dialer

import (
	"context"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type hContextDialer struct {
	contexts []context.Context
}

func (d *hContextDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.contexts = append(d.contexts, ctx)
	return nil, net.ErrClosed
}

func (d *hContextDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	d.contexts = append(d.contexts, ctx)
	return nil, net.ErrClosed
}

// The session is the outbound's own, not the user's whose connection asked for it.
func TestH_SessionDialerIsInternal(t *testing.T) {
	inner := &hContextDialer{}
	session := NewSession(inner)
	ctx := interrupt.ContextWithIsExternalConnection(context.Background(), true)
	ctx = adapter.WithContext(ctx, &adapter.InboundContext{Inbound: "tun-in", Outbound: "hy2"})
	_, _ = session.DialContext(ctx, N.NetworkUDP, M.ParseSocksaddr("192.0.2.1:443"))
	_, _ = session.ListenPacket(ctx, M.Socksaddr{})
	require.Len(t, inner.contexts, 2)
	for _, dialed := range inner.contexts {
		require.False(t, interrupt.IsExternalConnectionFromContext(dialed))
		require.Empty(t, adapter.ContextFrom(dialed).Inbound)
		require.Equal(t, "hy2", adapter.ContextFrom(dialed).Outbound)
	}
}
