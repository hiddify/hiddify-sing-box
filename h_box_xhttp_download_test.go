package box_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	singJSON "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func hStartXHTTPDownloadBox(t *testing.T, content string) *box.Box {
	t.Helper()
	ctx := include.Context(context.Background())
	options, err := singJSON.UnmarshalExtendedContext[option.Options](ctx, []byte(content))
	require.NoError(t, err)
	instance, err := box.New(box.Options{Context: ctx, Options: options})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())
	return instance
}

// The download of XHTTP goes to a server of its own. Given by name while the outbound's server is an
// address, it was never resolved: "domain not resolved". hiddify-app#3100
func TestH_XHTTPDownloadServerByName(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	keyPEM, certPEM, err := tls.GenerateCertificate(nil, nil, time.Now, "example.com", time.Now().Add(time.Hour))
	require.NoError(t, err)
	key, _ := json.Marshal(string(keyPEM))
	cert, _ := json.Marshal(string(certPEM))
	clientTLS := fmt.Sprintf(`{"enabled": true, "server_name": "example.com", "alpn": ["h2"], "certificate": %s}`, cert)
	const id = "b831381d-6324-4d53-ad4f-8cda48b30811"
	for _, protocol := range []struct{ name, user, client string }{
		{"vless", `"uuid": "` + id + `"`, `"uuid": "` + id + `"`},
		{"vmess", `"uuid": "` + id + `"`, `"uuid": "` + id + `", "security": "auto"`},
		{"trojan", `"password": "p"`, `"password": "p"`},
	} {
		for _, servers := range []struct{ name, upload, download string }{
			{"download by name", "127.0.0.1", "download.test"},
			{"upload by name", "upload.test", "127.0.0.1"},
			{"both by name", "upload.test", "download.test"},
			{"both addresses", "127.0.0.1", "127.0.0.1"},
		} {
			t.Run(protocol.name+"/"+servers.name, func(t *testing.T) {
				free, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				port := free.Addr().(*net.TCPAddr).Port
				free.Close()
				hStartXHTTPDownloadBox(t, fmt.Sprintf(`{
					"log": {"disabled": true},
					"inbounds": [{"type": %q, "listen": "127.0.0.1", "listen_port": %d, "users": [{%s}],
						"tls": {"enabled": true, "certificate": %s, "key": %s},
						"transport": {"type": "xhttp", "path": "/x"}}],
					"outbounds": [{"type": "direct"}]
				}`, protocol.name, port, protocol.user, cert, key))
				client := hStartXHTTPDownloadBox(t, fmt.Sprintf(`{
					"log": {"disabled": true},
					"dns": {"servers": [{"type": "hosts", "tag": "hosts",
						"predefined": {"upload.test": ["127.0.0.1"], "download.test": ["127.0.0.1"]}}]},
					"outbounds": [{"type": %q, "tag": "proxy", "server": %q, "server_port": %d, %s, "tls": %s,
						"transport": {"type": "xhttp", "path": "/x", "download":
							{"server": %q, "server_port": %d, "path": "/x", "tls": %s}}}]
				}`, protocol.name, servers.upload, port, protocol.client, clientTLS, servers.download, port, clientTLS))
				outbound, loaded := client.Outbound().Outbound("proxy")
				require.True(t, loaded)
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				conn, err := outbound.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNet(echo.Addr()))
				require.NoError(t, err)
				defer conn.Close()
				stop := time.AfterFunc(5*time.Second, func() { conn.Close() })
				defer stop.Stop()
				_, err = conn.Write([]byte("hello"))
				require.NoError(t, err)
				answer := make([]byte, 5)
				_, err = io.ReadFull(conn, answer)
				require.NoError(t, err)
				require.Equal(t, "hello", string(answer))
			})
		}
	}
}

// A download with a detour of its own does not use the outbound's dialer.
func TestH_XHTTPDownloadServerIsDomain(t *testing.T) {
	var none *option.V2RayTransportOptions
	require.False(t, none.DownloadServerIsDomain())
	for content, expected := range map[string]bool{
		`{"type": "ws"}`:    false,
		`{"type": "xhttp"}`: false,
		`{"type": "xhttp", "download": {"server": "127.0.0.1"}}`:                        false,
		`{"type": "xhttp", "download": {"server": "download.test"}}`:                    true,
		`{"type": "xhttp", "download": {"server": "download.test", "detour": "other"}}`: false,
	} {
		options, err := singJSON.UnmarshalExtendedContext[option.V2RayTransportOptions](context.Background(), []byte(content))
		require.NoError(t, err)
		require.Equal(t, expected, options.DownloadServerIsDomain(), content)
	}
}
