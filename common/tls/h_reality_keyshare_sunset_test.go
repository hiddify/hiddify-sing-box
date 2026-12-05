//go:build with_utls

package tls

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/sunset"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// An empty key_share is "auto" while sunset.RealityClassicalKeyShare is enabled, "hybrid" after
// it is removed; a key_share that is set is kept. hiddify/hiddify-app#2456
func TestH_RealityKeyShareDefault(t *testing.T) {
	change := sunset.RealityClassicalKeyShare
	require.Equal(t, "auto", realityKeyShare("", change.Since))
	require.Equal(t, "auto", realityKeyShare("", change.RemoveAt.Add(-time.Second)))
	require.Equal(t, "hybrid", realityKeyShare("", change.RemoveAt))
	for _, keyShare := range []string{"hybrid", "classical", "auto"} {
		require.Equal(t, keyShare, realityKeyShare(keyShare, change.Since))
		require.Equal(t, keyShare, realityKeyShare(keyShare, change.RemoveAt.Add(time.Hour)))
	}
}

// A client with key_share "auto" tells its outbound's sunset.Subject when it uses the classical
// key share, so the app can warn that the server needs an upgrade.
func TestH_RealityKeyShareSunsetWatch(t *testing.T) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	options := func(keyShare string) option.OutboundTLSOptions {
		return option.OutboundTLSOptions{
			Enabled:    true,
			ServerName: "sunset.example.com",
			UTLS:       &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"},
			Reality:    &option.OutboundRealityOptions{Enabled: true, PublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), KeyShare: keyShare},
		}
	}
	newClient := func(keyShare string) (*sunset.Subject, *RealityClientConfig) {
		subject := sunset.NewSubject()
		ctx := sunset.ContextWithSubject(context.Background(), subject)
		config, err := NewRealityClient(ctx, log.NewNOPFactory().Logger(), "sunset.example.com", options(keyShare))
		require.NoError(t, err, keyShare)
		return subject, config.(*RealityClientConfig)
	}

	subject, config := newClient("auto")
	require.Empty(t, subject.Using(), "hybrid until the server does not answer it")
	config.auto.access.Lock()
	config.auto.classical = true
	config.auto.access.Unlock()
	require.Equal(t, []*sunset.Change{sunset.RealityClassicalKeyShare}, subject.Using())
	require.Empty(t, subject.Warnings(sunset.RealityClassicalKeyShare.WarnFrom.Add(-time.Second)))
	require.Equal(t, []*sunset.Change{sunset.RealityClassicalKeyShare}, subject.Warnings(sunset.RealityClassicalKeyShare.WarnFrom))

	// a server chosen to be classical, or hybrid, is no compatibility path
	for _, keyShare := range []string{"classical", "hybrid"} {
		subject, _ := newClient(keyShare)
		require.Empty(t, subject.Using(), keyShare)
	}
}
