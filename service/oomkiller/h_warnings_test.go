package oomkiller

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// iOS repeats its warning more than once a second while the device is short of memory.
func TestH_RepeatedWarningsCleanUpOnce(t *testing.T) {
	var warnings systemWarnings
	now, usage := time.Now(), uint64(39<<20)
	cleanups := 0
	for i := range 90 { // a minute
		if warnings.due(now.Add(time.Duration(i)*time.Second*2/3), usage) {
			cleanups++
			warnings.cleaned(usage)
		}
	}
	require.Equal(t, 2, cleanups)

	now = now.Add(time.Hour)
	require.True(t, warnings.due(now, usage))
	warnings.cleaned(36 << 20)
	require.False(t, warnings.due(now.Add(2*time.Second), 37<<20))
	require.False(t, warnings.due(now.Add(time.Second/2), 39<<20), "just done")
	require.True(t, warnings.due(now.Add(2*time.Second), 39<<20), "there is something to free again")
}
