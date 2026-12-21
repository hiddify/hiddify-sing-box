//go:build with_wireguard

package box_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A WireGuard endpoint with a domain peer, behind another endpoint (as WireGuard behind WARP),
// starts: it resolves its detour at PostStart, which used to wait for the endpoint manager's lock
// that the manager held while starting it (hiddify-app#2987).
func TestH_EndpointBehindEndpointWithDomainPeerStarts(t *testing.T) {
	privateKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	peerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	endpoint := func(tag, peer, extra string) string {
		return `{
			"type": "wireguard", "tag": "` + tag + `"` + extra + `,
			"address": ["172.16.0.2/32"],
			"private_key": "` + privateKey.String() + `",
			"peers": [{
				"address": "` + peer + `", "port": 9,
				"public_key": "` + peerKey.PublicKey().String() + `",
				"allowed_ips": ["0.0.0.0/0"]
			}]
		}`
	}
	instance, _, _, err := hNewBox(t, `{
		`+hQuiet+`,
		"endpoints": [`+endpoint("wg", "localhost", `, "detour": "hop"`)+`,`+endpoint("hop", "127.0.0.1", "")+`]
	}`)
	require.NoError(t, err)
	started := make(chan error, 1)
	go func() { started <- instance.Start() }()
	select {
	case err := <-started:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("the start hung")
	}
}
