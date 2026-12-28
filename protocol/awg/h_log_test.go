package awg

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

// The log of a new endpoint tells its config, but none of the keys that open the tunnel.
func TestH_TheLogHasNoKeys(t *testing.T) {
	key := func(b byte) ([]byte, string) {
		content := bytes.Repeat([]byte{b}, 32)
		return content, base64.StdEncoding.EncodeToString(content)
	}
	private, privateText := key(1)
	public, publicText := key(2)
	shared, sharedText := key(3)
	header, _ := key(4)
	ctx := service.ContextWithDefaultRegistry(context.Background())
	var written bytes.Buffer
	factory := log.NewDefaultFactory(ctx, log.Formatter{DisableColors: true}, &written, "", nil, false)
	require.NoError(t, factory.Start())
	_, err := NewEndpoint(ctx, nil, factory.NewLogger("awg"), "awg", option.AwgEndpointOptions{
		PrivateKey: privateText,
		Address:    []netip.Prefix{netip.MustParsePrefix("10.0.0.2/32")},
		Awg:        option.AwgOptions{HeaderProtectionKey: hex.EncodeToString(header)},
		Peers:      []option.AwgPeerOptions{{Address: "192.0.2.1", Port: 4, PublicKey: publicText, PresharedKey: sharedText}},
	})
	require.NoError(t, err)
	content := written.String()
	require.Contains(t, content, "public_key="+hex.EncodeToString(public))
	for name, secret := range map[string][]byte{"private": private, "preshared": shared, "header protection": header} {
		require.NotContains(t, content, hex.EncodeToString(secret), name)
		require.NotContains(t, content, base64.StdEncoding.EncodeToString(secret), name)
	}
}
