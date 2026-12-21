package awg

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/stretchr/testify/require"
)

// A send with no connection yet, or after the bind closed, is ErrClosed, not
// ErrUnsupported: the device logged the latter as an error on every send
// while the endpoint unloaded or its detour was down.
func TestH_BindSendWithoutConnectionIsClosed(t *testing.T) {
	dialer := &hNotReadyDialer{}
	dialer.failures.Store(1 << 20)
	peer := netip.MustParseAddrPort("127.0.0.1:9")
	bind := newBind(context.Background(), dialer, peer, nil).(*bind_adapter)
	ep, err := bind.ParseEndpoint(peer.String())
	require.NoError(t, err)
	require.ErrorIs(t, bind.Send([][]byte{{1}}, ep), net.ErrClosed)
	_, _, err = bind.Open(0)
	require.NoError(t, err)
	require.ErrorIs(t, bind.Send([][]byte{{1}}, ep), net.ErrClosed)
	bind.abort()
	require.ErrorIs(t, bind.Send([][]byte{{1}}, ep), net.ErrClosed)
}
