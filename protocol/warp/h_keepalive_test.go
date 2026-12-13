package warp

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func TestH_WARPKeepaliveDefault25(t *testing.T) {
	require.Equal(t, uint16(25), warpKeepaliveOf(option.WARPEndpointOptions{}))
}

// The option reaches the peer of the inner WireGuard endpoint, with the plan's fallback and MTU.
func TestH_WARPKeepaliveOption(t *testing.T) {
	options := option.WARPEndpointOptions{WARPConfig: hWARPConfig(t, hWARPConfigJSON), PersistentKeepaliveInterval: 10}
	config := options.WARPConfig
	wgOptions, err := warpWireGuardOptions(options, config, "162.159.192.1", 2408, config.Peers[0].PublicKey)
	require.NoError(t, err)
	require.Equal(t, uint16(10), wgOptions.Peers[0].PersistentKeepaliveInterval)
	options.PersistentKeepaliveInterval = 0
	wgOptions, err = warpWireGuardOptions(options, config, "162.159.192.1", 2408, config.Peers[0].PublicKey)
	require.NoError(t, err)
	require.Equal(t, uint16(25), wgOptions.Peers[0].PersistentKeepaliveInterval, "the old value without the option")
}

func TestH_WARPKeepaliveClampedBelowStale(t *testing.T) {
	require.Equal(t, uint16(50), maxWARPKeepalive)
	require.Equal(t, maxWARPKeepalive, warpKeepaliveOf(option.WARPEndpointOptions{PersistentKeepaliveInterval: 300}))
	require.Equal(t, maxWARPKeepalive, warpKeepaliveOf(option.WARPEndpointOptions{PersistentKeepaliveInterval: maxWARPKeepalive}))
	// a rekey after 120 s, plus the keepalive and the slack, stays within the ready check
	require.LessOrEqual(t, rekeyAfterTime+handshakeSlack+time.Duration(maxWARPKeepalive)*time.Second, staleHandshake)
	_, err := NewWARPEndpoint(hTestContext(t), nil, hLogger(), "warp-tag", option.WARPEndpointOptions{PersistentKeepaliveInterval: 300})
	require.NoError(t, err, "a large value is lowered with a warning, not refused")
}
