//go:build with_utls

package tls

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

// A profile with "fingerprint": "Firefox" used to fail the outbound with "unknown uTLS fingerprint:
// Firefox" (hiddify-app#3086). Xray reads the names in any case.
func TestH_UTLSFingerprintNamesInAnyCase(t *testing.T) {
	for name, variants := range map[string][]string{
		"chrome":     {"Chrome", "CHROME"},
		"chrome_psk": {"Chrome_PSK"},
		"firefox":    {"Firefox", "FireFox"},
		"edge":       {"Edge"},
		"safari":     {"Safari"},
		"qq":         {"QQ"},
		"ios":        {"iOS"},
		"android":    {"Android"},
		"random":     {"Random"},
		"randomized": {"Randomized"},
	} {
		expected, err := uTLSClientHelloID(name)
		require.NoError(t, err)
		for _, variant := range variants {
			id, err := uTLSClientHelloID(variant)
			require.NoError(t, err, variant)
			require.Equal(t, expected, id, variant)
		}
	}
	// Still no silent fallback: a name that no one knows is an error, in the words of the profile.
	for _, unknown := range []string{"Firefoxx", "Chrome131", " "} {
		_, err := uTLSClientHelloID(unknown)
		require.EqualError(t, err, "unknown uTLS fingerprint: "+unknown)
	}
}

func TestH_UTLSClientFingerprintInAnyCase(t *testing.T) {
	_, err := NewUTLSClient(context.Background(), logger.NOP(), "example.com", option.OutboundTLSOptions{
		Enabled:    true,
		ServerName: "example.com",
		UTLS:       &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "Firefox"},
	})
	require.NoError(t, err)
}
