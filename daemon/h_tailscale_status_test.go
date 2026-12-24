package daemon

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/experimental/locale"

	"github.com/stretchr/testify/require"
)

// The app shows the state text: for an endpoint that failed to start it has the reason.
func TestH_TailscaleFailureInStateText(t *testing.T) {
	selected := &locale.Locale{TailscaleRunning: "Running", VPNError: "Error", Unknown: "Unknown"}
	failed := tailscaleEndpointStatusToProto("ts", &adapter.TailscaleEndpointStatus{BackendState: "Failed", Error: "open state: denied"}, selected)
	require.Equal(t, "Failed", failed.BackendState)
	require.Equal(t, "Error: open state: denied", failed.StateText)
	running := tailscaleEndpointStatusToProto("ts", &adapter.TailscaleEndpointStatus{BackendState: "Running"}, selected)
	require.Equal(t, "Running", running.StateText)
}
