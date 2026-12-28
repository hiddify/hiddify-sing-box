package psiphon

import (
	"encoding/base64"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// The tunnel core moves the files of an older client away: a config named any file of the device as one.
func TestH_PsiphonConfigMovesNoFiles(t *testing.T) {
	config, err := buildConfig(option.PsiphonOutboundOptions{Config: base64.StdEncoding.EncodeToString([]byte(`{
		"MigrateHomepageNoticesFilename":"/etc/a","MigrateRotatingNoticesFilename":"/etc/b","MigrateDataStoreDirectory":"/etc/c",
		"MigrateRemoteServerListDownloadFilename":"/etc/d","MigrateObfuscatedServerListDownloadDirectory":"/etc/e",
		"MigrateUpgradeDownloadFilename":"/etc/f","TrustedCACertificatesFilename":"/etc/g","GeoIPDatabasePath":"/etc/h",
		"LocalSocksProxyUnixPath":"/etc/i","LocalHttpProxyUnixPath":"/etc/j","PacketTunnelTunFileDescriptor":7}`))}, time.Second, "p")
	require.NoError(t, err)
	require.Zero(t, config.PacketTunnelTunFileDescriptor)
	value := reflect.ValueOf(config).Elem()
	for i := range value.NumField() {
		if field := value.Field(i); field.Kind() == reflect.String && field.CanInterface() {
			require.False(t, strings.HasPrefix(field.String(), "/etc/"), value.Type().Field(i).Name)
		}
	}
}
