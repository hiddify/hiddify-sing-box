//go:build with_quic && with_utls

package box_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

// Over QUIC the last bytes of a stream come together with its end. A reader that takes the end for an error loses them,
// as Xray's did: a short answer was empty (GFW-knocker/Xray-core 451349f1, hiddify-core#317).
func TestH_ShortAnswerOverQUIC(t *testing.T) {
	const answer = "a short answer"
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				conn.Read(make([]byte, 100))
				conn.Write([]byte(answer))
				conn.Close()
			}()
		}
	}()
	certPEM, keyPEM := hSelfSignedPEM(t)
	quote := func(text string) string { content, _ := json.Marshal(text); return string(content) }
	for name, users := range map[string][2]string{
		"vmess":  {`"users": [{"uuid": "` + hInteropUUID + `"}]`, `"uuid": "` + hInteropUUID + `"`},
		"vless":  {`"users": [{"uuid": "` + hInteropUUID + `"}]`, `"uuid": "` + hInteropUUID + `"`},
		"trojan": {`"users": [{"password": "secret"}]`, `"password": "secret"`},
	} {
		t.Run(name, func(t *testing.T) {
			port, mixedPort := strconv.Itoa(hFreeUDPPort(t)), hFreeTCPPort(t)
			hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "`+name+`", "listen": "127.0.0.1", "listen_port": `+port+`, `+users[0]+`,
				"transport": {"type": "quic"}, "tls": {"enabled": true, "certificate": `+quote(certPEM)+`, "key": `+quote(keyPEM)+`}}]}`, nil)
			hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
				"outbounds": [{"type": "`+name+`", "server": "127.0.0.1", "server_port": `+port+`, `+users[1]+`,
				"transport": {"type": "quic"}, "tls": {"enabled": true, "insecure": true, "server_name": "example.com"}}]}`, nil)
			client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(mixedPort)), socks.Version5, "", "")
			for range 100 {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(listener.Addr().String()))
				require.NoError(t, err)
				conn.SetDeadline(time.Now().Add(5 * time.Second))
				_, err = conn.Write([]byte("?"))
				require.NoError(t, err)
				got, _ := io.ReadAll(conn)
				conn.Close()
				cancel()
				require.Equal(t, answer, string(got))
			}
		})
	}
}
