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
	adapter.VPNAuthResponder
	challenge *adapter.VPNAuthChallenge
	status    adapter.VPNStatus // once it was answered
	completed error
}

func (o *lazyAuthOutbound) Status() adapter.Status { return adapter.StatusFailed }
func (o *lazyAuthOutbound) VPNStatus() adapter.VPNStatus {
	if o.challenge != nil {
		return adapter.VPNStatus{AuthChallenge: o.challenge}
	}
	return o.status
}

func (o *lazyAuthOutbound) CompleteAuthChallenge(string, adapter.VPNAuthResponse) error {
	if o.completed == nil {
		o.challenge = nil
	}
	return o.completed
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

// After the user's answer the client signs in with nothing pending: it stays until its tunnel is up or
// the login failed, and a little more, for the first connection through it.
func TestH_LazyStaysWhileItSignsInWithTheAnswer(t *testing.T) {
	setLazyTimes(t, time.Minute, time.Minute)
	answered := func(t *testing.T, completed error) (*Lazy, *lazyAuthOutbound) {
		lazy, _, _ := newTestLazy(t)
		conn, err := lazy.DialContext(context.Background(), N.NetworkTCP, M.Socksaddr{})
		require.NoError(t, err)
		asking := &lazyAuthOutbound{challenge: &adapter.VPNAuthChallenge{ID: "1"}, completed: completed}
		lazy.access.Lock()
		lazy.inner = asking
		lazy.access.Unlock()
		require.NoError(t, conn.Close())
		endpoint, release := adapter.HoldAuthEndpoint(lazy)
		require.Equal(t, completed, endpoint.CompleteAuthChallenge("1", adapter.VPNAuthResponse{}))
		release()
		asking.challenge = nil
		lazy.access.Lock()
		lazy.idleAt = time.Time{} // the last dial was long ago
		lazy.access.Unlock()
		lazy.unloadIdle()
		return lazy, asking
	}
	for name, ended := range map[string]adapter.VPNStatus{
		"connected": {TunnelInfo: new(adapter.VPNTunnelInfo)},
		"failed":    {Error: "authentication failed"},
	} {
		t.Run(name, func(t *testing.T) {
			lazy, asking := answered(t, nil)
			require.True(t, lazy.Loaded(), "it signs in")
			asking.status = ended
			lazy.unloadIdle()
			require.True(t, lazy.Loaded(), "just ended")
			require.False(t, lazy.signingInLocked())
			lazy.idleAt = time.Time{}
			lazy.unloadIdle()
			require.False(t, lazy.Loaded(), "nothing used it since")
		})
	}
	t.Run("not for ever", func(t *testing.T) {
		lazy, _ := answered(t, nil)
		lazy.loginUntil = time.Now()
		lazy.unloadIdle()
		lazy.idleAt = time.Time{}
		lazy.unloadIdle()
		require.False(t, lazy.Loaded())
	})
	t.Run("not for an answer that was not taken", func(t *testing.T) {
		lazy, _ := answered(t, adapter.ErrNoPendingVPNAuthChallenge)
		require.False(t, lazy.Loaded())
	})
	t.Run("put to rest", func(t *testing.T) {
		lazy, _ := answered(t, nil)
		lazy.Unload()
		require.False(t, lazy.Loaded())
	})
}
