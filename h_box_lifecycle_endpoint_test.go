//go:build with_wireguard

package box_test

import (
	"net"
	"strconv"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// Endpoints through a hot reload: one that follows a detour that changed is replaced and the old
// one closed, a lazy one is created as its stand-in, and one that listens gets its port back when
// its options change.
func TestH_HotReloadEndpoints(t *testing.T) {
	privateKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	peerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	listenPort := hFreeUDPPort(t)
	endpoint := func(tag, extra string) string {
		return `{
			"type": "wireguard", "tag": "` + tag + `"` + extra + `,
			"address": ["172.16.0.2/32"],
			"private_key": "` + privateKey.String() + `",
			"peers": [{
				"address": "127.0.0.1", "port": 9,
				"public_key": "` + peerKey.PublicKey().String() + `",
				"allowed_ips": ["0.0.0.0/0"]
			}]
		}`
	}
	config := func(endpoints, outbounds string) string {
		return `{
			` + hQuiet + `,
			"endpoints": [` + endpoints + `],
			"outbounds": [` + outbounds + `]
		}`
	}
	server := endpoint("server", `, "listen_port": `+strconv.Itoa(listenPort))
	instance, ctx, _, err := hNewBox(t, config(
		endpoint("wg", `, "detour": "hop"`)+`,`+server,
		`{"type": "direct", "tag": "hop"}, {"type": "selector", "tag": "select", "outbounds": ["wg", "server"]}`))
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	get := func(tag string) adapter.Outbound {
		found, loaded := instance.Outbound().Outbound(tag)
		require.True(t, loaded, tag)
		return found
	}
	wg, oldServer := get("wg"), get("server")
	require.Equal(t, C.TypeWireGuard, wg.Type())

	// the detour changes: the endpoint that uses it, and the group it is in, are created again
	result := hReload(t, instance, ctx, config(
		endpoint("wg", `, "detour": "hop"`)+`,`+server,
		`{"type": "direct", "tag": "hop", "tcp_fast_open": true}, {"type": "selector", "tag": "select", "outbounds": ["wg", "server"]}`))
	require.Equal(t, []string{"hop", "select", "wg"}, result.Outbounds.Replaced)
	require.NotSame(t, wg, get("wg"))
	require.Equal(t, C.TypeWireGuard, get("wg").Type())
	require.Same(t, oldServer, get("server"), "an endpoint nothing changed for keeps running")
	require.Same(t, adapter.Outbound(get("wg")), hOutbound(t, instance, "select").(adapter.OutboundGroup).Selected("tcp"))

	// the one that listens changes: the new one listens on the same port
	changedServer := endpoint("server", `, "mtu": 1300, "listen_port": `+strconv.Itoa(listenPort))
	result = hReload(t, instance, ctx, config(
		endpoint("wg", `, "detour": "hop"`)+`,`+changedServer,
		`{"type": "direct", "tag": "hop", "tcp_fast_open": true}, {"type": "selector", "tag": "select", "outbounds": ["wg", "server"]}`))
	require.Equal(t, []string{"select", "server"}, result.Outbounds.Replaced)
	require.NotSame(t, oldServer, get("server"))
	require.Equal(t, C.TypeWireGuard, get("server").Type(), "the replacement could not start: %v", adapter.StatusError(get("server")))

	// lazy, then gone: the stand-in, then nothing, and the port is free
	result = hReload(t, instance, ctx, config(
		endpoint("wg", `, "lazy": true, "detour": "hop"`),
		`{"type": "direct", "tag": "hop", "tcp_fast_open": true}, {"type": "selector", "tag": "select", "outbounds": ["wg"]}`))
	require.Equal(t, []string{"server"}, result.Outbounds.Removed)
	lazy, isLazy := get("wg").(adapter.LazyOutbound)
	require.True(t, isLazy)
	_, isEndpoint := hOutbound(t, instance, "wg").(adapter.Endpoint)
	require.True(t, isEndpoint, "a lazy endpoint is an endpoint")
	listener, err := net.ListenPacket("udp", "127.0.0.1:"+strconv.Itoa(listenPort))
	require.NoError(t, err, "the removed endpoint still listens")
	listener.Close()
	require.NoError(t, instance.Close())
	require.False(t, lazy.Loaded())
}
