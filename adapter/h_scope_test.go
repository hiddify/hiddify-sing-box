package adapter

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/log"
	"github.com/stretchr/testify/require"
)

// A scope makes its context when it is asked for, and it ends as before: with the scope, or with
// the parent, whether it was asked for before or after.
func TestH_ScopeContextIsMadeWhenNeeded(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	parent, cancel := context.WithCancel(context.Background())
	early, late, closed := NewScope(parent, logger), NewScope(parent, logger), NewScope(parent, logger)
	require.Nil(t, early.ctx, "nobody asked for it")
	ctx := early.Context()
	require.NoError(t, ctx.Err())
	require.Equal(t, ctx, early.Context(), "one context")
	require.NoError(t, early.Close())
	require.Error(t, ctx.Err())

	require.NoError(t, closed.Close())
	require.Error(t, closed.Context().Err(), "asked for after it closed")
	require.Error(t, closed.Start("x", nil, StartStateStart))

	cancel()
	require.Error(t, late.Context().Err())
	require.Error(t, late.Start("x", nil, StartStateStart))
}
