package psiphon

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

func TestH_PsiphonServerAffinityGracePeriod(t *testing.T) {
	config, err := buildConfig(option.PsiphonOutboundOptions{}, time.Minute, "psiphon")
	require.NoError(t, err)
	require.Nil(t, config.EstablishTunnelServerAffinityGracePeriodMilliseconds, "unset keeps the tunnel core's default")

	config, err = buildConfig(option.PsiphonOutboundOptions{ServerAffinityGracePeriod: badoption.Duration(8 * time.Second)}, time.Minute, "psiphon")
	require.NoError(t, err)
	require.NotNil(t, config.EstablishTunnelServerAffinityGracePeriodMilliseconds)
	require.Equal(t, 8000, *config.EstablishTunnelServerAffinityGracePeriodMilliseconds)
}

func TestH_PsiphonServerAffinityGracePeriodCommitted(t *testing.T) {
	config, err := buildConfig(option.PsiphonOutboundOptions{ServerAffinityGracePeriod: badoption.Duration(8 * time.Second)}, time.Minute, "psiphon")
	require.NoError(t, err)
	config.DataRootDirectory = t.TempDir()
	config.MigrateDataStoreDirectory = ""
	config.MigrateObfuscatedServerListDownloadDirectory = ""
	config.MigrateRemoteServerListDownloadFilename = ""
	require.NoError(t, config.Commit(false))
	require.Equal(t, 8*time.Second, config.GetParameters().Get().Duration("EstablishTunnelServerAffinityGracePeriod"))
}
