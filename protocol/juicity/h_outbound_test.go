package juicity

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	tjuicity "github.com/sagernet/sing-box/transport/juicity"

	"github.com/stretchr/testify/require"
)

// The chain hash is the one of the reference: the leaf's SHA-256, folded with each next one.
func TestH_JuicityCertChainHash(t *testing.T) {
	leaf, ca := []byte("leaf certificate"), []byte("ca certificate")
	leafHash, caHash := sha256.Sum256(leaf), sha256.Sum256(ca)
	require.Nil(t, tjuicity.CertChainHash(nil))
	require.Equal(t, leafHash[:], tjuicity.CertChainHash([][]byte{leaf}))
	folded := sha256.Sum256(append(append([]byte(nil), leafHash[:]...), caHash[:]...))
	require.Equal(t, folded[:], tjuicity.CertChainHash([][]byte{leaf, ca}))
	require.NotEqual(t, tjuicity.CertChainHash([][]byte{ca, leaf}), tjuicity.CertChainHash([][]byte{leaf, ca}))
}

// pinned_certchain_sha256 is read as hex and as every base64 form. The reference client reads a
// hex value as base64 and then never matches it.
func TestH_JuicityDecodeCertChainHash(t *testing.T) {
	hash := sha256.Sum256([]byte("chain"))
	for _, value := range []string{
		hex.EncodeToString(hash[:]),
		base64.URLEncoding.EncodeToString(hash[:]),
		base64.StdEncoding.EncodeToString(hash[:]),
		base64.RawURLEncoding.EncodeToString(hash[:]),
		base64.RawStdEncoding.EncodeToString(hash[:]),
		" " + base64.URLEncoding.EncodeToString(hash[:]) + "\n",
	} {
		decoded, err := DecodeCertChainHash(value)
		require.NoError(t, err, value)
		require.Equal(t, hash[:], decoded, value)
	}
	for _, value := range []string{"abc", "!!!", base64.StdEncoding.EncodeToString(hash[:16]), hex.EncodeToString(hash[:]) + "00"} {
		_, err := DecodeCertChainHash(value)
		require.Error(t, err, value)
	}
}

// Without a tls block the outbound is still built, with TLS on.
func TestH_JuicityOutboundDefaultTLS(t *testing.T) {
	_, err := NewOutbound(context.Background(), nil, log.NewNOPFactory().Logger(), "juicity", option.JuicityOutboundOptions{
		ServerOptions: option.ServerOptions{Server: "127.0.0.1", ServerPort: 443},
		UUID:          "b831381d-6324-4d53-ad4f-8cda48b30811",
	})
	require.NoError(t, err)
}
