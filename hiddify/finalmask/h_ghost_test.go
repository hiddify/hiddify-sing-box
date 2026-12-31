package finalmask

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/ghost"
	"github.com/sagernet/sing-box/hiddify/tcpreset"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func hBuildTCP(maskType, settings string) (*Masks, error) {
	return Build(&option.FinalMaskOptions{TCP: []option.FinalMaskItem{{Type: maskType, Settings: []byte(settings)}}})
}

func TestH_GhostSettings(t *testing.T) {
	for settings, want := range map[string]ghost.Options{
		`{"sni":"White.example.com"}`:                               {Names: []string{"white.example.com"}, DelayMin: 20 * time.Millisecond, DelayMax: 20 * time.Millisecond},
		`{"sni":["a.com","b.com"],"delay":"120-200","strict":true}`: {Names: []string{"a.com", "b.com"}, Strict: true, DelayMin: 120 * time.Millisecond, DelayMax: 200 * time.Millisecond},
		`{"sni":"a.com, b.com","delay":5}`:                          {Names: []string{"a.com", "b.com"}, DelayMin: 5 * time.Millisecond, DelayMax: 5 * time.Millisecond},
	} {
		masks, err := hBuildTCP("ghost", settings)
		require.NoError(t, err, settings)
		require.Equal(t, want, masks.tcp[0].(*ghostTcpmask).options, settings)
	}
	for _, settings := range []string{`{}`, `{"sni":"a_b"}`, `{"sni":"a..com"}`, `{"sni":7}`, `{"sni":"a.com","delay":0}`, `{"sni":"a.com","delay":3000}`} {
		_, err := hBuildTCP("ghost", settings)
		require.Error(t, err, settings)
	}
}

func TestH_TCPResetSettings(t *testing.T) {
	for settings, want := range map[string]tcpreset.Options{
		``: {Method: "ttl", KeepAlive: 5 * time.Second},
		`{"method":"TTL","ttl":"auto","keepAlive":7}`: {Method: "ttl", KeepAlive: 7 * time.Second},
		`{"ttl":11}`:       {Method: "ttl", TTL: 11, KeepAlive: 5 * time.Second},
		`{"method":"seq"}`: {Method: "seq", KeepAlive: 5 * time.Second},
	} {
		masks, err := hBuildTCP("tcp-reset", settings)
		require.NoError(t, err, settings)
		require.Equal(t, want, *masks.TCPReset(), settings)
		require.False(t, masks.HasTCP(), "it is no mask of the bytes")
	}
	for _, settings := range []string{`{"method":"md5"}`, `{"ttl":0}`, `{"ttl":256}`, `{"method":"seq","ttl":9}`, `{"keepAlive":0}`} {
		_, err := hBuildTCP("tcp-reset", settings)
		require.Error(t, err, settings)
	}
	_, err := hBuildTCP("tcp-reset", `{"strict":true}`)
	require.Equal(t, tcpreset.Supported, err == nil)
	_, err = Build(&option.FinalMaskOptions{TCP: []option.FinalMaskItem{{Type: "tcp-reset"}, {Type: "tcp-reset"}}})
	require.Error(t, err)
}
