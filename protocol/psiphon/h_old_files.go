package psiphon

import "github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"

// withoutOldFiles takes the paths of an older Psiphon client's files out of config: the tunnel core moves
// what is there into its data directory. This client never had such files, and the config may come
// with a profile, which could name any file or folder of the device to be moved away.
func withoutOldFiles(config *psiphon.Config) {
	config.MigrateHomepageNoticesFilename = ""
	config.MigrateRotatingNoticesFilename = ""
	config.MigrateDataStoreDirectory = ""
	config.MigrateRemoteServerListDownloadFilename = ""
	config.MigrateObfuscatedServerListDownloadDirectory = ""
	config.MigrateUpgradeDownloadFilename = ""
	// and what else is of this device: files to read, sockets to make, and a TUN by its number among this
	// process's open files
	config.TrustedCACertificatesFilename = ""
	config.GeoIPDatabasePath = ""
	config.LocalSocksProxyUnixPath = ""
	config.LocalHttpProxyUnixPath = ""
	config.PacketTunnelTunFileDescriptor = 0
}
