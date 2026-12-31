package option

import (
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

// V2RayXDriveOptions configures the "xdrive" V2Ray transport, Xray-core's XDRIVE: the connection
// is carried in files of a storage service (Google Drive, S3, a database, a "template" of HTTP
// requests, or a local folder) that the client and the server both reach, so no packet goes to the server. The
// fields are those of Xray's xdriveSettings.
type V2RayXDriveOptions struct {
	Service string `json:"service,omitempty"` // google-drive, s3, db, template or local
	// Endpoint is the storage: the URL of an S3 bucket or of a table (service "db"), a Drive folder id, or
	// a local directory. RemoteFolder is its name from before Xray 26.12.31.
	Endpoint          string                     `json:"endpoint,omitempty"`
	RemoteFolder      string                     `json:"remote_folder,omitempty"`
	Secrets           badoption.Listable[string] `json:"secrets,omitempty"`
	SegmentBytes      uint32                     `json:"segment_bytes,omitempty"`
	FlushIntervalMs   uint32                     `json:"flush_interval_ms,omitempty"`
	PollIntervalMs    uint32                     `json:"poll_interval_ms,omitempty"`
	MaxPollIntervalMs uint32                     `json:"max_poll_interval_ms,omitempty"`
	SessionTTLSeconds uint32                     `json:"session_ttl_seconds,omitempty"`
	Concurrency       uint32                     `json:"concurrency,omitempty"`
	EagerWindowMs     uint32                     `json:"eager_window_ms,omitempty"`
	HoleTimeoutMs     uint32                     `json:"hole_timeout_ms,omitempty"`
	Template          json.RawMessage            `json:"template,omitempty"`
	S3                *V2RayXDriveS3Options      `json:"s3,omitempty"`
	DB                *V2RayXDriveDBOptions      `json:"db,omitempty"`
	Xmux              *V2RayXHTTPXmuxOptions     `json:"xmux,omitempty"`
	// FrontingAddress and FrontingPort, when set, are dialed for every host of the service
	// instead of its own address, with the TLS server name still that host (Xray's
	// streamSettings "address" and "port").
	FrontingAddress string `json:"fronting_address,omitempty"`
	FrontingPort    uint16 `json:"fronting_port,omitempty"`
}

type V2RayXDriveS3Options struct {
	Region string `json:"region,omitempty"`
	Prefix string `json:"prefix,omitempty"` // of the object keys

	// The bucket as it was written before Xray 26.12.31, in place of the transport's endpoint. The
	// remote_folder is the prefix then.
	Endpoint  string `json:"endpoint,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	PathStyle *bool  `json:"path_style,omitempty"`
}

// V2RayXDriveDBOptions is Xray's xdriveSettings.db. Prefix is for Redis, all the others are for MySQL
// and PostgreSQL.
type V2RayXDriveDBOptions struct {
	Prefix          string `json:"prefix,omitempty"`
	AutoCreateTable *bool  `json:"auto_create_table,omitempty"`
	DeleteBatchSize uint32 `json:"delete_batch_size,omitempty"`
	PrefetchCount   uint32 `json:"prefetch_count,omitempty"`
	PrefetchBytes   uint32 `json:"prefetch_bytes,omitempty"`
	DisablePrefetch bool   `json:"disable_prefetch,omitempty"`
	MaxOpenConns    uint32 `json:"max_open_conns,omitempty"`
	MaxIdleConns    uint32 `json:"max_idle_conns,omitempty"`
}
