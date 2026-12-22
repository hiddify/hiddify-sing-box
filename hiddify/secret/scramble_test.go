package secret

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestH_ScrambledPrivateKeyOpens(t *testing.T) {
	priv, pub, err := GenerateKeyPair()
	require.NoError(t, err)
	scrambled, err := ScramblePrivateKey(priv)
	require.NoError(t, err)
	again, err := ScramblePrivateKey(priv)
	require.NoError(t, err)
	require.Equal(t, scrambled, again, "reproducible builds")

	key, err := DecodeB64(priv)
	require.NoError(t, err)
	require.Contains(t, scrambled, "NOT_allowed_to_extract")
	require.NotContains(t, scrambled, " ", "it is one word of -ldflags")
	raw, err := DecodeB64(strings.TrimPrefix(scrambled, privateKeyNotice))
	require.NoError(t, err)
	require.NotContains(t, scrambled, priv)
	require.False(t, bytes.Contains(raw, key), "the key is not in the embedded value")

	for name, embedded := range map[string]string{"scrambled": scrambled, "plain": priv} {
		restore := SetPrivateKeyForTest(embedded, pub)
		k, err := appPrivateKey()
		require.NoError(t, err, name)
		require.Equal(t, pub, Encode(k.PublicKey().Bytes()), name)
		sealed, err := Seal("", "", []byte("data"))
		require.NoError(t, err, name)
		plain, err := Open(sealed, "")
		require.NoError(t, err, name)
		require.Equal(t, "data", string(plain), name)
		env, err := SealEnvelope("", "open me", []byte("data"))
		require.NoError(t, err, name)
		plain, err = OpenEnvelope(env, "open me")
		require.NoError(t, err, name)
		require.Equal(t, "data", string(plain), name)
		restore()
	}
}

func TestH_ScrambleRefusesWhatIsNoKey(t *testing.T) {
	for _, bad := range []string{"", "not base64!", "AAAA"} {
		_, err := ScramblePrivateKey(bad)
		require.Error(t, err, bad)
	}
}
