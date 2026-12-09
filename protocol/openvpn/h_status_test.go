package openvpn

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/stretchr/testify/require"
)

func TestH_ClientEndpointStatusFailsWithTerminalError(t *testing.T) {
	c := &ClientEndpoint{statusUpdated: make(chan struct{})}
	require.Equal(t, adapter.StatusReady, c.Status())
	require.NoError(t, adapter.StatusError(c))

	c.setTerminalError(E.New("authentication failed: terminal (auth-retry none)"))
	require.Equal(t, adapter.StatusFailed, c.Status())
	require.EqualError(t, adapter.StatusError(c), "authentication failed: terminal (auth-retry none)")
}
