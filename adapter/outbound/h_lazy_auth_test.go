package outbound

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type lazyAuthOutbound struct {
	adapter.VPNAuthEndpoint
	challenge *adapter.VPNAuthChallenge
}

func (o *lazyAuthOutbound) Status() adapter.Status { return adapter.StatusFailed }
func (o *lazyAuthOutbound) VPNStatus() adapter.VPNStatus {
	return adapter.VPNStatus{AuthChallenge: o.challenge}
}

// A lazy VPN client whose server waits for a code stays while the user types it, though its dial
// failed long ago: closing it would end the login, and the next one sends another code.
func TestH_LazyStaysWhileTheServerWaitsForTheUser(t *testing.T) {
	setLazyTimes(t, 10*time.Millisecond, time.Minute)
	lazy, _, _ := newTestLazy(t)
	require.Nil(t, adapter.PendingAuthChallenge(lazy), "not loaded")
	conn, err := lazy.DialContext(context.Background(), N.NetworkTCP, M.Socksaddr{})
	require.NoError(t, err)
	require.Nil(t, adapter.PendingAuthChallenge(lazy), "it never asks")

	asking := &lazyAuthOutbound{challenge: &adapter.VPNAuthChallenge{ID: "1"}}
	lazy.access.Lock()
	lazy.inner = asking
	lazy.access.Unlock()
	require.NoError(t, conn.Close())
	time.Sleep(100 * time.Millisecond)
	require.True(t, lazy.Loaded())
	require.Equal(t, "1", adapter.PendingAuthChallenge(lazy).ID)

	lazy.Unload()
	require.False(t, lazy.Loaded(), "put to rest on purpose")
}
