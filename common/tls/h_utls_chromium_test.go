//go:build with_utls

package tls

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func TestH_IsChromium(t *testing.T) {
	for _, test := range []struct {
		fingerprint      string
		reality, ech, is bool
	}{
		{"chrome", false, false, true},
		{"", false, false, true},
		{"edge", false, false, true},
		{"qq", false, false, true},
		{"chrome", true, false, true},
		{"chrome", false, true, true},
		{"firefox", false, false, false},
		{"firefox", true, false, false},
		{"safari", false, false, false},
		{"android", false, false, false},
		{"randomized", false, false, false},
	} {
		options := option.OutboundTLSOptions{Enabled: true, ServerName: "example.com", UTLS: &option.OutboundUTLSOptions{Enabled: true, Fingerprint: test.fingerprint}}
		if test.reality {
			options.Reality = &option.OutboundRealityOptions{Enabled: true, PublicKey: "jNXHt1yRo0vDuchQlIP6Z0ZvjT3KtzVI-T4E7RoLJS0"}
		}
		if test.ech {
			options.ECH = &option.OutboundECHOptions{Enabled: true}
		}
		config, err := NewClient(context.Background(), logger.NOP(), "example.com", options)
		require.NoError(t, err)
		require.Equal(t, test.is, IsChromium(config), test)
	}
	config, err := NewClient(context.Background(), logger.NOP(), "example.com", option.OutboundTLSOptions{Enabled: true})
	require.NoError(t, err)
	require.False(t, IsChromium(config))
	require.False(t, IsChromium(nil))
}
