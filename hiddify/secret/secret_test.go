package secret

import (
	"crypto/ecdh"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func withTestKey(t *testing.T) {
	t.Helper()
	priv, pub, err := GenerateKeyPair()
	require.NoError(t, err)
	t.Cleanup(SetPrivateKeyForTest(priv, pub))
}

func TestH_SealOpenRoundTrip(t *testing.T) {
	withTestKey(t)
	sealed, err := Seal("", "", []byte(`{"SponsorId":"X"}`))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(sealed, FullPrefix))
	require.NotContains(t, sealed, "SponsorId")

	plain, ok := TryDecrypt(sealed)
	require.True(t, ok)
	require.Equal(t, `{"SponsorId":"X"}`, string(plain))

	again, err := Seal("", "", []byte(`{"SponsorId":"X"}`))
	require.NoError(t, err)
	require.NotEqual(t, sealed, again, "a fresh key and nonce per seal")
}

func TestH_SealWithPassword(t *testing.T) {
	withTestKey(t)
	sealed, err := Seal("", "pw", []byte("data"))
	require.NoError(t, err)
	plain, err := Open(sealed, "")
	require.NoError(t, err, "the app key opens it")
	require.Equal(t, "data", string(plain))
	plain, err = Open(sealed, "pw")
	require.NoError(t, err, "the password opens it")
	require.Equal(t, "data", string(plain))
	_, err = Open(sealed, "no")
	require.ErrorIs(t, err, ErrWrongPassword)

	noSlot, err := Seal("", "", []byte("data"))
	require.NoError(t, err)
	_, err = Open(noSlot, "pw")
	require.ErrorIs(t, err, ErrWrongPassword, "no password slot: nothing reveals it")
}

func TestH_LegacyPrefixStillOpens(t *testing.T) {
	withTestKey(t)
	sealed, err := Seal("", "", []byte("data"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(sealed, "henc://"))
	rest, ok := CutPrefix(sealed)
	require.True(t, ok)
	plain, err := Open(LegacyPrefix+rest, "")
	require.NoError(t, err)
	require.Equal(t, "data", string(plain))
	require.True(t, IsSealed(LegacyPrefix+rest))
}

func TestH_TryDecryptTreatsOtherValuesAsNotEncrypted(t *testing.T) {
	withTestKey(t)
	_, otherPub, err := GenerateKeyPair()
	require.NoError(t, err)
	forOther, err := Seal(otherPub, "", []byte("data"))
	require.NoError(t, err)
	for name, value := range map[string]string{
		"plain base64":    "eyJTcG9uc29ySWQiOiJYIn0=",
		"not base64":      FullPrefix + "not base64!",
		"too short":       FullPrefix + "AAAA",
		"another key's":   forOther,
		"empty":           "",
		"prefix only":     FullPrefix,
		"plain JSON text": `{"a":1}`,
	} {
		_, ok := TryDecrypt(value)
		require.False(t, ok, name)
	}

	sealed, err := Seal("", "", []byte("data"))
	require.NoError(t, err)
	restore := SetPrivateKeyForTest("", PublicKey)
	defer restore()
	require.False(t, CanOpen())
	_, ok := TryDecrypt(sealed)
	require.False(t, ok, "a build without the private key cannot open it")
}

func TestH_PublicKeyFollowsPrivateKey(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	require.NoError(t, err)
	restore := SetPrivateKeyForTest(priv, officialPublicKey)
	defer restore()
	PublicKey = officialPublicKey
	if k, err := appPrivateKey(); err == nil && k != nil {
		require.Equal(t, pub, Encode(k.PublicKey().Bytes()))
	}
}

func TestH_EnvelopeNeedsKeyAndPassword(t *testing.T) {
	withTestKey(t)
	for _, content := range []string{`{"outbounds":[]}`, "https://example.com/sub"} {
		env, err := SealEnvelope("", "open me", []byte(content))
		require.NoError(t, err)
		require.True(t, IsEnvelope(env))
		require.False(t, strings.HasPrefix(env, FullPrefix), "an envelope has no prefix")
		require.True(t, IsEnvelope(FullPrefix+env), "a prefix in front is still read")
		require.False(t, IsEnvelope("henc://AQ"))
		require.True(t, IsEnvelope(LegacyPrefix+env), "the earlier prefix is still read")
		withPrefix, err := OpenEnvelope(FullPrefix+env, "open me")
		require.NoError(t, err)
		require.Equal(t, content, string(withPrefix))
		sealed, err := Seal("", "", []byte(content))
		require.NoError(t, err)
		require.False(t, IsEnvelope(sealed), "a sealed config is not an envelope")
		plain, err := OpenEnvelope(env, "open me")
		require.NoError(t, err)
		require.Equal(t, content, string(plain))
		_, err = OpenEnvelope(env, "wrong")
		require.ErrorIs(t, err, ErrNeedOpeningPassword)
		_, err = OpenEnvelope(env, "")
		require.ErrorIs(t, err, ErrNeedOpeningPassword)
		_, err = Open(env, "")
		require.ErrorIs(t, err, ErrNeedOpeningPassword, "the app key alone does not open it")
	}

	sealed, err := Seal("", "", []byte(`{"outbounds":[{"type":"vless","server":"1.2.3.4"}]}`))
	require.NoError(t, err)
	env, err := SealEnvelope("", "pw", []byte(sealed+"\n"))
	require.NoError(t, err)
	require.Less(t, len(env), len(sealed)+92, "a sealed text inside is carried as bytes")
	plain, err := OpenEnvelope(env, "pw")
	require.NoError(t, err)
	require.Equal(t, sealed, string(plain))

	open, err := SealEnvelope("", "", []byte("x"))
	require.NoError(t, err)
	require.False(t, EnvelopeNeedsPassword(open))
	require.True(t, EnvelopeNeedsPassword(env))
	plain, err = OpenEnvelope(open, "ignored")
	require.NoError(t, err, "no opening password: the app key alone opens it")
	require.Equal(t, "x", string(plain))
	_, err = Open(open, "")
	require.ErrorIs(t, err, ErrNeedOpeningPassword, "Open does not release an envelope")

	_, otherPub, err := GenerateKeyPair()
	require.NoError(t, err)
	forOther, err := SealEnvelope(otherPub, "pw", []byte("x"))
	require.NoError(t, err)
	_, err = OpenEnvelope(forOther, "pw")
	require.Error(t, err, "another app key cannot open it, even with the password")
}

// An envelope for one device's own key opens with that key and not with the app key or another
// device's, with the public key known or not.
func TestH_EnvelopeForAnotherRecipient(t *testing.T) {
	withTestKey(t)
	device, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	other, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	public := Encode(device.PublicKey().Bytes())
	for _, password := range []string{"", "pw"} {
		envelope, err := SealEnvelope(public, password, []byte("hello"))
		require.NoError(t, err)
		plain, err := OpenEnvelope(envelope, password, other, device)
		require.NoError(t, err)
		require.Equal(t, "hello", string(plain))

		want := ErrOtherRecipient
		if password != "" {
			want = ErrNeedOpeningPassword
		}
		_, err = OpenEnvelope(envelope, password)
		require.ErrorIs(t, err, want)
		_, err = OpenEnvelope(envelope, password, other)
		require.ErrorIs(t, err, want)

		forApp, err := SealEnvelope("", password, []byte("app"))
		require.NoError(t, err)
		plain, err = OpenEnvelope(forApp, password, device)
		require.NoError(t, err)
		require.Equal(t, "app", string(plain))
	}
}
