//go:build with_tailscale && with_gvisor

package box_test

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/sagernet/sing-box/adapter"

	"github.com/stretchr/testify/require"
)

// hTailscaleConfig is a box with a Tailscale endpoint whose control server refuses at once.
func hTailscaleConfig(directory, more string) string {
	return `{
		` + hQuiet + `,
		"endpoints": [{
			"type": "tailscale", "tag": "ts", "hostname": "test",
			"state_directory": ` + strconv.Quote(filepath.ToSlash(directory)) + `,
			"taildrop_directory": ` + strconv.Quote(filepath.ToSlash(directory+"-files")) + `,
			"control_url": "http://127.0.0.1:1"
		}],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"final": "direct"}` + more + `
	}`
}

// Tailscale that cannot start used to stop the core, and with it every other server.
func TestH_BoxStartsWithoutTailscale(t *testing.T) {
	for name, more := range map[string]string{
		"endpoint":             "",
		"certificate provider": `, "certificate_providers": [{"type": "tailscale", "tag": "cert", "endpoint": "ts"}]`,
	} {
		t.Run(name, func(t *testing.T) {
			directory := filepath.Join(t.TempDir(), "tailscale")
			require.NoError(t, os.MkdirAll(filepath.Join(directory, "tailscaled.state"), 0o700)) // not a file: Tailscale cannot read it
			instance, _, _, err := hNewBox(t, hTailscaleConfig(directory, more))
			require.NoError(t, err)
			require.NoError(t, instance.Start())
			endpoint, loaded := instance.Outbound().Outbound("ts")
			require.True(t, loaded)
			require.Equal(t, adapter.StatusFailed, endpoint.Status())
			require.ErrorContains(t, adapter.StatusError(endpoint), "tailscaled.state")
			require.Contains(t, adapter.DisplayType(endpoint), "tailscaled.state", "the app shows the reason")
			require.Equal(t, adapter.StatusReady, hOutbound(t, instance, "direct").Status())
			require.NoError(t, instance.Close())
		})
	}
}

// A state file cut short does not even fail Tailscale: it starts without a login, and the file is kept.
func TestH_BoxStartsWithCorruptTailscaleState(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "tailscale")
	require.NoError(t, os.MkdirAll(directory, 0o700))
	statePath := filepath.Join(directory, "tailscaled.state")
	require.NoError(t, os.WriteFile(statePath, []byte(`{"_machinekey":`), 0o600))
	instance, _, _, err := hNewBox(t, hTailscaleConfig(directory, ""))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	endpoint, loaded := instance.Outbound().Outbound("ts")
	require.True(t, loaded)
	require.NoError(t, adapter.StatusError(endpoint))
	require.Equal(t, adapter.StatusReady, endpoint.Status())
	kept, err := filepath.Glob(statePath + ".corrupt-*")
	require.NoError(t, err)
	require.Len(t, kept, 1)
	content, err := os.ReadFile(kept[0])
	require.NoError(t, err)
	require.Equal(t, `{"_machinekey":`, string(content))
	require.NoError(t, instance.Close())
}
