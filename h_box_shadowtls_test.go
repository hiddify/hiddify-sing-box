package box_test

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

// A ShadowTLS outbound that only carries a Shadowsocks one is tested by its own handshake: the
// URL test through it alone reached the Shadowsocks server, which closed it (hiddify-app#3013).
func TestH_ShadowTLSLayerIsTestedByConnection(t *testing.T) {
	cover := httptest.NewUnstartedServer(http.NotFoundHandler())
	cover.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	cover.StartTLS()
	defer cover.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer target.Close()
	port := strconv.Itoa(hFreeTCPPort(t))
	const key = "AQEBAQEBAQEBAQEBAQEBAQ=="
	hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [
		{"type": "shadowtls", "listen": "127.0.0.1", "listen_port": `+port+`, "version": 3, "users": [{"password": "p"}], "detour": "ss",
			"handshake": {"server": "127.0.0.1", "server_port": `+strconv.Itoa(cover.Listener.Addr().(*net.TCPAddr).Port)+`}},
		{"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1", "method": "2022-blake3-aes-128-gcm", "password": "`+key+`"}
	]}`, nil)

	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{"log": {"disabled": true},
		"experimental": {"monitoring": {"urls": ["`+target.URL+`"]}},
		"outbounds": [
			{"type": "selector", "tag": "select", "outbounds": ["proxy"]},
			{"type": "shadowsocks", "tag": "proxy", "detour": "layer", "server": "127.0.0.1", "server_port": `+port+`, "method": "2022-blake3-aes-128-gcm", "password": "`+key+`"},
			{"type": "shadowtls", "tag": "layer", "server": "127.0.0.1", "server_port": `+port+`, "version": 3, "password": "p",
				"tls": {"enabled": true, "server_name": "example.com", "insecure": true}}
		]}`))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	defer instance.Close()
	require.NoError(t, instance.Start())
	monitor := monitoring.Get(ctx)
	for _, tag := range []string{"proxy", "layer"} {
		require.Eventually(t, func() bool {
			history := monitor.OutboundsHistory("")[tag]
			return history != nil && history.Delay != 0
		}, 10*time.Second, 20*time.Millisecond, tag)
		require.Less(t, monitor.OutboundsHistory("")[tag].Delay, monitoring.TimeoutDelay, tag)
	}
}
