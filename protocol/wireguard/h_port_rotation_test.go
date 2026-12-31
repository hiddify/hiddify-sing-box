package wireguard

import (
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

// wrotation is the name of GFW-knocker's Xray-core, and means the same (hiddify-core#317).
func TestH_PortRotationOption(t *testing.T) {
	const peer = `, "peers": [{"address": "192.0.2.1", "port": 1}]}`
	for config, want := range map[string]int{
		`{"mtu": 1280` + peer:                            0,
		`{"port_rotation": 500` + peer:                   500,
		`{"wrotation": 500` + peer:                       500,
		`{"wrotation": 500, "port_rotation": 500` + peer: 500,
		`{"wrotation": 500, "port_rotation": 400` + peer: -1,
		`{"wrotation": -5` + peer:                        -1,
		`{"wrotation": 5, "listen_port": 1` + peer:       -1,
		`{"wrotation": 5, "peers": [{"port": 1}]}`:       -1,
		`{"wrotation": 5}`:                               -1,
	} {
		var options option.WireGuardEndpointOptions
		require.NoError(t, json.Unmarshal([]byte(config), &options), config)
		packets, err := options.Rotation()
		if want < 0 {
			require.Error(t, err, config)
			continue
		}
		require.NoError(t, err, config)
		require.Equal(t, want, packets, config)
	}
}
