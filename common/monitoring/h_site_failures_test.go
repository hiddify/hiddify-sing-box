package monitoring

import (
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Failures in a row are counted, those of one moment once, and forgotten by an answer or in time.
func TestH_SiteFailures(t *testing.T) {
	var f siteFailures
	now := time.Now()
	fails := func(at time.Duration) bool { return f.fails("a", "site", 2, time.Minute, now.Add(at)) }
	f.observe("a", "site", io.EOF, now)
	f.observe("a", "site", io.EOF, now.Add(time.Millisecond))
	require.False(t, fails(0), "connections of one moment")
	f.observe("a", "site", io.ErrClosedPipe, now.Add(2*time.Second))
	require.False(t, fails(2*time.Second), "given up by the app")
	f.observe("a", "site", io.EOF, now.Add(3*time.Second))
	require.True(t, fails(4*time.Second))
	require.False(t, f.fails("b", "site", 2, time.Minute, now))
	f.observe("a", "site", nil, now.Add(5*time.Second))
	require.False(t, fails(5*time.Second))
	f.observe("a", "site", io.EOF, now.Add(6*time.Second))
	f.observe("a", "site", io.EOF, now.Add(8*time.Second))
	require.True(t, fails(9*time.Second))
	require.False(t, fails(2*time.Minute), "tried through it again")
	require.False(t, fails(9*time.Second), "and counted from the start")
}
