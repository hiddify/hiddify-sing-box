package openvpn

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/stretchr/testify/require"
)

func TestH_ClientEndpointStatusFailsWithTerminalError(t *testing.T) {
	c := &ClientEndpoint{statusUpdated: make(chan struct{}), onDemand: true}
	require.Equal(t, adapter.StatusReady, c.Status())
	require.NoError(t, adapter.StatusError(c))

	c.setTerminalError(E.New("authentication failed: terminal (auth-retry none)"))
	require.Equal(t, adapter.StatusFailed, c.Status())
	require.EqualError(t, adapter.StatusError(c), "authentication failed: terminal (auth-retry none)")
}

// Before its tunnel is configured a client that is not on demand is connecting, not ready, so
// monitoring waits for it instead of testing a handshake in progress.
func TestH_ClientEndpointStatusConnectingBeforeTunnel(t *testing.T) {
	c := &ClientEndpoint{statusUpdated: make(chan struct{})}
	c.state.Store(&clientState{started: true})
	require.Equal(t, adapter.StatusConnecting, c.Status())

	c.setTerminalError(E.New("authentication failed"))
	require.Equal(t, adapter.StatusFailed, c.Status())
}

func TestH_ClientEndpointOnDemandStaysReady(t *testing.T) {
	c := &ClientEndpoint{statusUpdated: make(chan struct{}), onDemand: true}
	c.state.Store(&clientState{})
	require.Equal(t, adapter.StatusReady, c.Status())
}
