package redact

import (
	"errors"
	"fmt"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestH_Redact(t *testing.T) {
	t.Cleanup(func() { Set(nil) })
	require.False(t, Active())
	require.Equal(t, "dial a.example", String("dial a.example"))
	err := fmt.Errorf("dial a.example: %w", io.EOF)
	require.Same(t, err, Error(err))

	Set(New([]string{"example", "a.example", ""}))
	require.True(t, Active())
	require.Equal(t, "dial ***, ***", String("dial a.example, example"))
	require.EqualError(t, Error(err), "dial ***: EOF")
	require.ErrorIs(t, Error(err), io.EOF)
	require.NoError(t, Error(nil))
	plain := errors.New("no value")
	require.Same(t, plain, Error(plain))

	joined := Join(Current(), New([]string{"other"}))
	require.Equal(t, "*** ***", joined.String("a.example other"))
	require.Same(t, joined, Join(joined, nil))
	require.Same(t, joined, Join(nil, joined))
	require.Nil(t, Join(nil, nil))

	Set(New(nil))
	require.True(t, Active(), "a hidden config with no value to hide")
	require.Equal(t, "x", String("x"))
}

// Text that is no UTF-8 ended the stream of the proxies, or the log, to the app.
func TestStringIsUTF8(t *testing.T) {
	if got := String("bad \xff answer سلام"); got != "bad \uFFFD answer سلام" {
		t.Fatalf("%q", got)
	}
}
