package box_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

// The finalmask fakehost2 under the transports that are HTTP/1.1 without TLS: a filter on the way reads the
// allowed name in every Host, the server goes by the real one in the target, and the data arrives
// (GFW-knocker/Xray-core 11acd25d, hiddify-core#318).
func TestH_FakeHost2(t *testing.T) {
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer echo.Close()
	go func() {
		for {
			conn, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { io.Copy(conn, conn); conn.Close() }()
		}
	}()
	for name, transport := range map[string]string{
		"ws":               `{"type": "ws", "path": "/p", "headers": {"Host": "real.example"}}`,
		"httpupgrade":      `{"type": "httpupgrade", "path": "/p", "host": "real.example"}`,
		"xhttp packet-up":  `{"type": "xhttp", "mode": "packet-up", "path": "/p", "host": "real.example"}`,
		"xhttp stream-up":  `{"type": "xhttp", "mode": "stream-up", "path": "/p", "host": "real.example"}`,
		"xhttp stream-one": `{"type": "xhttp", "mode": "stream-one", "path": "/p", "host": "real.example"}`,
	} {
		for _, first := range []string{"", "none"} {
			if false {
				continue // our server of it closes a connection whose first request is another; a CDN does not
			}
			t.Run(name+" "+first, func(t *testing.T) {
				serverPort, mixedPort := strconv.Itoa(hFreeTCPPort(t)), hFreeTCPPort(t)
				hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "vless", "listen": "127.0.0.1", "listen_port": `+serverPort+`,
					"users": [{"uuid": "`+hInteropUUID+`"}], "transport": `+transport+`}]}`, nil)
				var access sync.Mutex
				var seen bytes.Buffer // what a filter sees from the client
				filter, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)
				defer filter.Close()
				go func() {
					for {
						client, err := filter.Accept()
						if err != nil {
							return
						}
						server, err := net.Dial("tcp", "127.0.0.1:"+serverPort)
						if err != nil {
							client.Close()
							continue
						}
						go func() { io.Copy(client, server); client.Close() }()
						go func() {
							io.Copy(server, io.TeeReader(client, writerFunc(func(b []byte) (int, error) {
								access.Lock()
								defer access.Unlock()
								return seen.Write(b)
							})))
							server.Close()
						}()
					}
				}()
				hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
					"outbounds": [{"type": "vless", "server": "127.0.0.1", "server_port": `+strconv.Itoa(filter.Addr().(*net.TCPAddr).Port)+`, "uuid": "`+hInteropUUID+`",
					"transport": `+transport+`, "finalmask": {"tcp": [{"type": "fakehost2", "settings": {"host1_domain": "allowed.example", "firstRequest": "`+first+`"}}]}}]}`, nil)
				client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(mixedPort)), socks.Version5, "", "")
				data := make([]byte, 1<<20)
				rand.Read(data)
				for range 3 {
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(echo.Addr().String()))
					require.NoError(t, err)
					conn.SetDeadline(time.Now().Add(20 * time.Second))
					go conn.Write(data)
					got := make([]byte, len(data))
					_, err = io.ReadFull(conn, got)
					require.NoError(t, err)
					require.True(t, bytes.Equal(data, got))
					conn.Close()
					cancel()
				}
				access.Lock()
				defer access.Unlock()
				require.NotContains(t, seen.String(), "Host: real.example")
				require.Contains(t, seen.String(), " http://real.example/p")
				require.Contains(t, seen.String(), "Host: allowed.example\r\n")
				require.Equal(t, first == "", bytes.HasPrefix(seen.Bytes(), []byte("GET /cdn-cgi/trace HTTP/1.1\r\n")))
			})
		}
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }
