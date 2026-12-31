package v2rayxdrive

import (
	"testing"

	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

// A bucket as it was written before Xray 26.12.31 keeps its objects where they were.
func TestH_S3BucketForms(t *testing.T) {
	no := false
	secrets := []string{"key", "secret"}
	for name, test := range map[string]struct {
		options          option.V2RayXDriveOptions
		endpoint, prefix string
	}{
		"old, path style": {option.V2RayXDriveOptions{RemoteFolder: "a/b", S3: &option.V2RayXDriveS3Options{Endpoint: "https://s3.example.org:9000", Bucket: "bucket"}}, "https://s3.example.org:9000/bucket", "a/b"},
		"old, a gateway":  {option.V2RayXDriveOptions{RemoteFolder: "a", S3: &option.V2RayXDriveS3Options{Endpoint: "https://example.org/s3/", Bucket: "bucket"}}, "https://example.org/s3/bucket", "a"},
		"old, by host":    {option.V2RayXDriveOptions{RemoteFolder: "a", S3: &option.V2RayXDriveS3Options{Endpoint: "https://s3.example.org:9000", Bucket: "bucket", PathStyle: &no}}, "https://bucket.s3.example.org:9000", "a"},
		"new":             {option.V2RayXDriveOptions{Endpoint: "https://s3.example.org/bucket"}, "https://s3.example.org/bucket", ""},
		"new, prefix":     {option.V2RayXDriveOptions{Endpoint: "https://s3.example.org/bucket", S3: &option.V2RayXDriveS3Options{Prefix: "a"}}, "https://s3.example.org/bucket", "a"},
	} {
		t.Run(name, func(t *testing.T) {
			test.options.Service, test.options.Secrets = "s3", secrets
			config, err := buildConfig(test.options, false)
			require.NoError(t, err)
			require.Equal(t, test.endpoint, config.Endpoint)
			require.Equal(t, test.prefix, config.S3.GetPrefix())
		})
	}
	for name, options := range map[string]option.V2RayXDriveOptions{
		"no bucket":   {S3: &option.V2RayXDriveS3Options{Endpoint: "https://s3.example.org"}, RemoteFolder: "a"},
		"no folder":   {S3: &option.V2RayXDriveS3Options{Endpoint: "https://s3.example.org", Bucket: "bucket"}},
		"both forms":  {Endpoint: "https://s3.example.org/b", RemoteFolder: "a", S3: &option.V2RayXDriveS3Options{Endpoint: "https://s3.example.org", Bucket: "bucket"}},
		"two folders": {Endpoint: "https://s3.example.org/b", RemoteFolder: "https://s3.example.org/c"},
		"IP by host":  {RemoteFolder: "a", S3: &option.V2RayXDriveS3Options{Endpoint: "https://192.0.2.1", Bucket: "bucket", PathStyle: &no}},
	} {
		t.Run(name, func(t *testing.T) {
			options.Service, options.Secrets = "s3", secrets
			_, err := buildConfig(options, false)
			require.Error(t, err)
		})
	}
}

func TestH_DatabaseStorage(t *testing.T) {
	config, err := buildConfig(option.V2RayXDriveOptions{
		Service: "db", Endpoint: "mysql://db.example.org/mydb/objects", Secrets: []string{"user", "password"},
		DB: &option.V2RayXDriveDBOptions{MaxOpenConns: 3, DisablePrefetch: true},
	}, false)
	require.NoError(t, err)
	require.EqualValues(t, 3, config.Db.MaxOpenConns)
	require.True(t, config.Db.DisablePrefetch)
	_, err = buildConfig(option.V2RayXDriveOptions{Service: "db", Endpoint: "redis://db.example.org/0", Secrets: []string{"password"}, DB: &option.V2RayXDriveDBOptions{Prefix: "link-a"}}, false)
	require.NoError(t, err)
	_, err = buildConfig(option.V2RayXDriveOptions{Service: "db", Secrets: []string{"user", "password"}}, false)
	require.Error(t, err)
}
