package box_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

func hTwoPeerConfig(t *testing.T, lazy string, final string) string {
	key := func() wgtypes.Key {
		key, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		return key
	}
	return `{
		` + hQuiet + `,
		"endpoints": [{"type": "wireguard", "tag": "wg"` + lazy + `, "address": "10.9.0.2/32", "private_key": "` + key().String() + `", "peers": [
			{"tag": "first", "address": "127.0.0.1", "port": 9, "public_key": "` + key().PublicKey().String() + `"},
			{"tag": "second", "address": "127.0.0.1", "port": 10, "public_key": "` + key().PublicKey().String() + `"}
		]}],
		"outbounds": [
			{"type": "selector", "tag": "select", "outbounds": [{"tag": "wg", "peer": "second"}, {"tag": "wg", "peer": "first"}, "direct"]},
			{"type": "direct", "tag": "direct"}
		],
		"route": {"final": ` + final + `}
	}`
}

// A peer of a WireGuard endpoint is an outbound of its own when it is named with the endpoint, also when
// the endpoint is lazy; the first peer is the endpoint itself. A hot reload, which does not know the derived
// outbounds, leaves such a config alone.
func TestH_WireGuardPeerReference(t *testing.T) {
	for _, lazy := range []string{"", `, "lazy": true`} {
		config := hTwoPeerConfig(t, lazy, `"select"`)
		instance, ctx, _, err := hNewBox(t, config)
		require.NoError(t, err)
		require.NoError(t, instance.Start())
		selector := hOutbound(t, instance, "select").(adapter.OutboundGroup)
		require.Equal(t, []string{"wg[peer=second]", "wg", "direct"}, selector.All())
		derived := hOutbound(t, instance, "wg[peer=second]")
		require.Equal(t, []string{"wg"}, derived.Dependencies())
		require.Contains(t, derived.Network(), N.NetworkTCP)

		options := hParseOptions(t, ctx, config)
		result, err := instance.HotReloadWithResult(context.Background(), &options)
		require.NoError(t, err, "nothing changed")
		require.True(t, result.IsEmpty())
		options = hParseOptions(t, ctx, strings.Replace(config, `"final": "select"`, `"final": "direct"`, 1))
		_, err = instance.HotReloadWithResult(context.Background(), &options)
		require.ErrorContains(t, err, "hot reload cannot change")
		require.NoError(t, instance.Close())
	}
	_, _, _, err := hNewBox(t, hTwoPeerConfig(t, "", `{"tag": "wg", "peer": "third"}`))
	require.ErrorContains(t, err, "WireGuard peer not found: third")
}

// The endpoint a reference names has a detour that is such a reference too. When it is lazy it is created for the
// first one, and binding the second waited for the lock of the first: the box never started.
func TestH_WireGuardPeerBehindAPeer(t *testing.T) {
	// the endpoint of hTwoPeerConfig, with tag instead of wg and more fields
	endpoint := func(tag, fields string) string {
		config := hTwoPeerConfig(t, fields, `"select"`)
		start := strings.Index(config, `{"type": "wireguard"`)
		return strings.Replace(config[start:strings.Index(config, `]}],`)+2], `"wg"`, `"`+tag+`"`, 1)
	}
	config := func(lazy string, detourOfOther string) string {
		return strings.Replace(hTwoPeerConfig(t, lazy+`, "detour": {"tag": "other", "peer": "second"}`, `"select"`),
			`"endpoints": [`, `"endpoints": [`+endpoint("other", lazy+detourOfOther)+`, `, 1)
	}
	start := func(config string) (instance *box.Box, err error) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			instance, _, _, err = hNewBox(t, config)
			if err == nil {
				err = instance.Start()
			}
		}()
		select {
		case <-done:
			return instance, err
		case <-time.After(20 * time.Second):
			t.Fatal("the box does not start")
			return nil, nil
		}
	}
	for _, lazy := range []string{"", `, "lazy": true`} {
		instance, err := start(config(lazy, ""))
		require.NoError(t, err, lazy)
		require.Equal(t, []string{"wg"}, hOutbound(t, instance, "wg[peer=second]").Dependencies())
		require.Equal(t, []string{"other"}, hOutbound(t, instance, "other[peer=second]").Dependencies())
		require.NoError(t, instance.Close())

		instance, err = start(config(lazy, `, "detour": {"tag": "wg", "peer": "second"}`))
		require.ErrorContains(t, err, "circular", lazy)
		if instance != nil {
			instance.Close()
		}
	}
}

// Dials of what is created after the start that name the same peer at once share one derived outbound.
func TestH_LateReferencesAtOnce(t *testing.T) {
	config := strings.Replace(hTwoPeerConfig(t, `, "lazy": true`, `"direct"`), `{"tag": "wg", "peer": "second"}, `, "", 1)
	instance, _, _, err := hNewBox(t, config)
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	defer instance.Close()
	for peer, want := range map[string]string{"first": "wg", "second": "wg[peer=second]"} {
		var (
			group sync.WaitGroup
			tags  [8]string
			errs  [8]error
		)
		reference := option.OutboundReference{Tag: "wg", Parameters: json.RawMessage(`{"peer": "` + peer + `"}`)}
		for i := range tags {
			group.Go(func() { errs[i] = instance.Outbound().BindReference(reference, &tags[i]) })
		}
		group.Wait()
		for i := range tags {
			require.NoError(t, errs[i])
			require.Equal(t, want, tags[i])
		}
	}
	require.Error(t, instance.Outbound().BindReference(option.OutboundReference{Tag: "wg", Parameters: json.RawMessage(`{"peer": "third"}`)}, nil))
}
