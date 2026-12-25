package psiphon

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// The tunnel core would set the garbage collection of the whole process.
func TestH_PsiphonLeavesTheGarbageCollectorAlone(t *testing.T) {
	config, err := buildConfig(option.PsiphonOutboundOptions{DataDirectory: t.TempDir()}, time.Minute, "psiphon")
	require.NoError(t, err)
	require.True(t, config.DisableForcedGarbageCollection)
}
