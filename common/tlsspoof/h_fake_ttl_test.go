package tlsspoof

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestH_FakeTTLMethodParse(t *testing.T) {
	t.Parallel()
	method, err := ParseMethod(MethodNameFakeTTL)
	require.NoError(t, err)
	require.Equal(t, MethodFakeTTL, method.Kind())
	require.Equal(t, MethodNameFakeTTL, method.String())
	require.Equal(t, DefaultFakeTTL, method.TTL())
	require.False(t, MethodNeedsPrivilege(method))
	require.True(t, MethodNeedsPrivilege(MethodWrongSequence))

	_, err = ParseMethod("fake-ttl-nope")
	require.Error(t, err)
}

func TestH_FakeTTLWithTTL(t *testing.T) {
	t.Parallel()
	method, err := MethodFakeTTL.WithTTL(3)
	require.NoError(t, err)
	require.Equal(t, MethodFakeTTL, method.Kind())
	require.Equal(t, 3, method.TTL())
	require.Equal(t, MethodNameFakeTTL, method.String())

	method, err = MethodFakeTTL.WithTTL(0)
	require.NoError(t, err)
	require.Equal(t, DefaultFakeTTL, method.TTL())

	_, err = MethodFakeTTL.WithTTL(256)
	require.Error(t, err)
	_, err = MethodWrongChecksum.WithTTL(4)
	require.Error(t, err, "only fake-ttl takes a ttl")
	require.Equal(t, 0, MethodWrongChecksum.TTL())
}

func TestH_ParseOptionsWithTTL(t *testing.T) {
	t.Parallel()
	_, _, err := ParseOptionsWithTTL("", "", 5)
	require.Error(t, err, "spoof_ttl without spoof")

	if !FakeTTLSupported {
		_, _, err = ParseOptionsWithTTL("allowed.test", MethodNameFakeTTL, 0)
		require.Error(t, err)
		return
	}
	spoof, method, err := ParseOptionsWithTTL("allowed.test", MethodNameFakeTTL, 5)
	require.NoError(t, err)
	require.Equal(t, "allowed.test", spoof)
	require.Equal(t, 5, method.TTL())

	_, _, err = ParseOptionsWithTTL("allowed.test", MethodNameWrongSequence, 5)
	require.Error(t, err)
}
