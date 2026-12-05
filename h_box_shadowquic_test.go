package box_test

import (
	"context"
	"testing"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func hNewShadowQUICBox(t *testing.T, outbound string) error {
	t.Helper()
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{"log": {"disabled": true}, "outbounds": [`+outbound+`]}`))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err == nil {
		instance.Close()
	}
	return err
}

// a ShadowQUIC outbound loads with the fields of an sq:// link, and one it cannot run fails at
// load with what to change; without with_shadowquic it says to rebuild
func TestH_ShadowQUICOutboundValidates(t *testing.T) {
	err := hNewShadowQUICBox(t, `{"type": "shadowquic", "server": "127.0.0.1", "server_port": 443, "username": "u", "password": "p",
		"server_name": "www.example.com", "alpn": ["h3"], "congestion_control": "cubic", "udp_over_stream": true, "zero_rtt_handshake": true}`)
	if !hShadowQUICIncluded {
		require.ErrorContains(t, err, "with_shadowquic")
		return
	}
	require.NoError(t, err)
	require.ErrorContains(t, hNewShadowQUICBox(t, `{"type": "shadowquic", "server": "127.0.0.1", "server_port": 443, "username": "u"}`), "password")
	require.ErrorContains(t, hNewShadowQUICBox(t, `{"type": "shadowquic", "server": "127.0.0.1", "server_port": 443, "username": "u", "password": "p",
		"congestion_control": "brutal"}`), "congestion_control")
}

func hNewShadowQUICInboundBox(t *testing.T, inbound string) error {
	t.Helper()
	ctx := include.Context(context.Background())
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(`{"log": {"disabled": true}, "inbounds": [`+inbound+`]}`))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	if err == nil {
		instance.Close()
	}
	return err
}

// a server config it cannot run fails at load: no users, no upstream to imitate
func TestH_ShadowQUICInboundValidates(t *testing.T) {
	const upstream = `"jls_upstream": {"address": "www.example.com:443"}`
	err := hNewShadowQUICInboundBox(t, `{"type": "shadowquic", "listen_port": 1, "users": [{"username": "u", "password": "p"}], `+upstream+`}`)
	if !hShadowQUICIncluded {
		require.ErrorContains(t, err, "with_shadowquic")
		return
	}
	require.NoError(t, err)
	require.ErrorContains(t, hNewShadowQUICInboundBox(t, `{"type": "shadowquic", "listen_port": 1, `+upstream+`}`), "users")
	require.ErrorContains(t, hNewShadowQUICInboundBox(t, `{"type": "shadowquic", "listen_port": 1, "users": [{"username": "u", "password": "p"}]}`), "jls_upstream")
	require.ErrorContains(t, hNewShadowQUICInboundBox(t, `{"type": "shadowquic", "listen_port": 1, "users": [{"username": "u"}], `+upstream+`}`), "password")
	require.ErrorContains(t, hNewShadowQUICInboundBox(t, `{"type": "shadowquic", "listen_port": 1, "users": [{"username": "u", "password": "p"}], `+upstream+`, "congestion_control": "brutal"}`), "congestion_control")
}
