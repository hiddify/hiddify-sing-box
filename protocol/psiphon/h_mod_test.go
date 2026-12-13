package psiphon

import (
	"encoding/base64"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/secret"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

func hModConfig(t *testing.T, options option.PsiphonOutboundOptions, tag string) (dataRoot string, modded bool) {
	t.Helper()
	config, err := buildConfig(options, defaultEstablishTunnelTimeout, tag)
	require.NoError(t, err)
	return config.DataRootDirectory, isModPsiphon(config, "")
}

func TestH_PsiphonModServerList(t *testing.T) {
	official, modded := hModConfig(t, option.PsiphonOutboundOptions{EgressRegion: "DE"}, "psiphon")
	require.False(t, modded, "Psiphon's own servers")
	require.Equal(t, filepath.Join(defaultDataDirectory, "psiphon"), official)

	same, modded := hModConfig(t, option.PsiphonOutboundOptions{
		RemoteServerListURL:                defaultRemoteServerListURL,
		RemoteServerListSignaturePublicKey: defaultSignaturePublicKey,
	}, "psiphon")
	require.False(t, modded, "a link that names Psiphon's own list and key is Psiphon")
	require.Equal(t, official, same)

	byURL, modded := hModConfig(t, option.PsiphonOutboundOptions{RemoteServerListURL: "https://example.invalid/list"}, "psiphon")
	require.True(t, modded, "another server list")
	byKey, modded := hModConfig(t, option.PsiphonOutboundOptions{RemoteServerListSignaturePublicKey: "KEY"}, "psiphon")
	require.True(t, modded, "another key")
	both, modded := hModConfig(t, option.PsiphonOutboundOptions{
		RemoteServerListURL:                "https://example.invalid/list",
		RemoteServerListSignaturePublicKey: "KEY",
	}, "psiphon")
	require.True(t, modded)

	for _, dir := range []string{byURL, byKey, both} {
		require.NotEqual(t, official, dir, "never the files of Psiphon's own servers")
		require.Equal(t, filepath.Join(defaultDataDirectory+modDirectorySuffix), filepath.Dir(filepath.Dir(dir)))
	}
	require.NotEqual(t, byURL, byKey, "nor those of another ModPsiphon")
	require.NotEqual(t, byURL, both)
	require.NotEqual(t, byKey, both)
}

func TestH_PsiphonModFromConfig(t *testing.T) {
	// a config that names its own server is a ModPsiphon too, whether base64 or sealed
	custom := `{"TargetServerEntry": "an-entry"}`
	_, modded := hModConfig(t, option.PsiphonOutboundOptions{Config: base64.StdEncoding.EncodeToString([]byte(custom))}, "psiphon")
	require.True(t, modded)
	private, public := hTestKeyPair(t)
	hWithEmbedded(t, private, public, "")
	sealed, err := secret.Seal(public, "", []byte(custom))
	require.NoError(t, err)
	_, modded = hModConfig(t, option.PsiphonOutboundOptions{Config: sealed}, "psiphon")
	require.True(t, modded, "sealed for the app's public key")
	// its own in-proxy brokers, which hand out server entries too
	brokers := `{"InproxyBrokerSpecs": [{"BrokerPublicKey": "KEY", "BrokerRootObfuscationSecret": "SECRET"}]}`
	_, modded = hModConfig(t, option.PsiphonOutboundOptions{Config: base64.StdEncoding.EncodeToString([]byte(brokers))}, "psiphon")
	require.True(t, modded, "its own brokers")
	// a config that changes only its channel keeps Psiphon's servers
	_, modded = hModConfig(t, option.PsiphonOutboundOptions{Config: base64.StdEncoding.EncodeToString([]byte(`{"SponsorId":"CCCCCCCCCCCCCCCC"}`))}, "psiphon")
	require.False(t, modded)
}

func TestH_PsiphonModEmbeddedConfigIsOfficial(t *testing.T) {
	private, public := hTestKeyPair(t)
	encrypted, err := secret.Seal(public, "", []byte(hTestPartnerConfig))
	require.NoError(t, err)
	hWithEmbedded(t, private, public, encrypted)

	dir, modded := hModConfig(t, option.PsiphonOutboundOptions{Config: "hiddify"}, "psiphon")
	require.False(t, modded, "the app's own config, with its own keys, is Psiphon")
	require.Equal(t, filepath.Join(defaultDataDirectory, "psiphon"), dir)

	// the same config sealed by anyone for the app's public key, with another list: a ModPsiphon
	_, modded = hModConfig(t, option.PsiphonOutboundOptions{Config: "hiddify", RemoteServerListURL: "https://example.invalid/list"}, "psiphon")
	require.True(t, modded)
}

func TestH_PsiphonModDisplayType(t *testing.T) {
	official, err := NewOutbound(hTestContext(), nil, log.NewNOPFactory().Logger(), "psiphon", option.PsiphonOutboundOptions{})
	require.NoError(t, err)
	t.Cleanup(func() { official.(*Outbound).Close() })
	require.Equal(t, "Psiphon", adapter.DisplayType(official))

	mod, err := NewOutbound(hTestContext(), nil, log.NewNOPFactory().Logger(), "mod", option.PsiphonOutboundOptions{
		RemoteServerListURL:                "https://example.invalid/list",
		RemoteServerListSignaturePublicKey: "KEY",
	})
	require.NoError(t, err)
	t.Cleanup(func() { mod.(*Outbound).Close() })
	require.Equal(t, displayModPsiphon, adapter.DisplayType(mod))
}
