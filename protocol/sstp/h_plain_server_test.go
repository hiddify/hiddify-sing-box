package sstp

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
)

func TestH_PlainServerConfig(t *testing.T) {
	for content, plain := range map[string]bool{
		`{"tls": {"enabled": false}}`:                       true,
		`{"tls": {}}`:                                       true,
		`{"tls": {"certificate_path": "a.crt"}}`:            false,
		`{"tls": {"enabled": false, "server_name": "a.b"}}`: false,
		`{"tls": {"enabled": true}}`:                        false,
	} {
		var options option.SSTPServerEndpointOptions
		require.NoError(t, json.Unmarshal([]byte(content), &options), content)
		require.NotNil(t, options.TLS, content)
		require.Equal(t, plain, isPlainServer(options.TLS), content)
	}
}

func TestH_PlainServerWarnsOffLoopback(t *testing.T) {
	for listen, warns := range map[string]bool{
		`{}`:                             false,
		`{"listen": "127.0.0.1"}`:        false,
		`{"listen": "127.0.0.5"}`:        false,
		`{"listen": "::1"}`:              false,
		`{"listen": "::ffff:127.0.0.1"}`: false,
		`{"listen": "0.0.0.0"}`:          true,
		`{"listen": "::"}`:               true,
		`{"listen": "192.168.1.2"}`:      true,
	} {
		var options option.SSTPServerEndpointOptions
		require.NoError(t, json.Unmarshal([]byte(listen), &options), listen)
		var output bytes.Buffer
		factory := log.NewDefaultFactory(context.Background(), log.Formatter{BaseTime: time.Now()}, &output, "", nil, false)
		require.NoError(t, factory.Start())
		warnPlainServer(factory.Logger(), options.ListenOptions)
		require.NoError(t, factory.Close())
		require.Equal(t, warns, output.Len() > 0, "%s: %s", listen, output.String())
	}
}
