package sunset

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestH_SunsetChangesDates(t *testing.T) {
	ids := map[string]bool{}
	for _, change := range Changes {
		require.NotEmpty(t, change.ID)
		require.False(t, ids[change.ID], "duplicate id %s", change.ID)
		ids[change.ID] = true
		require.True(t, change.Since.Before(change.WarnFrom), change.ID)
		require.True(t, change.WarnFrom.Before(change.RemoveAt), change.ID)
	}
}

func TestH_SunsetChangeDates(t *testing.T) {
	change := &Change{ID: "test", Since: date(2026, 1, 1), WarnFrom: date(2026, 2, 1), RemoveAt: date(2026, 3, 1)}
	require.True(t, change.Enabled(change.Since))
	require.False(t, change.Warns(change.Since))
	require.True(t, change.Warns(change.WarnFrom))
	require.True(t, change.Enabled(change.RemoveAt.Add(-time.Nanosecond)))
	require.False(t, change.Enabled(change.RemoveAt))
	require.True(t, change.Warns(change.RemoveAt.Add(24*time.Hour)), "the warning explains why the server stopped working")
}

func TestH_SunsetSubject(t *testing.T) {
	a := &Change{ID: "a", WarnFrom: date(2026, 2, 1)}
	b := &Change{ID: "b", WarnFrom: date(2026, 4, 1)}

	Watch(context.Background(), a, func() bool { return true }) // no subject: nothing to record

	subject := NewSubject()
	ctx := ContextWithSubject(context.Background(), subject)
	var usesA, usesB bool
	Watch(ctx, a, func() bool { return usesA })
	Watch(ctx, a, func() bool { return true }) // a second component of the same outbound
	Watch(ctx, b, func() bool { return usesB })
	require.Equal(t, []*Change{a}, subject.Using(), "once, though two components take it")
	usesB = true
	require.Equal(t, []*Change{a, b}, subject.Using())
	require.Equal(t, []*Change{a}, subject.Warnings(date(2026, 3, 1)))
	require.Equal(t, []*Change{a, b}, subject.Warnings(date(2026, 4, 1)))

	var none *Subject
	require.Nil(t, none.Using())
	require.Empty(t, none.Warnings(date(2030, 1, 1)))
}
