//go:build with_quic

package box_test

import (
	"context"
	"strconv"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

// A QUIC server answers the sources it is for and no others, and a Shadowsocks one, which reads many packets at a time.
func TestH_AllowedSourceIPs(t *testing.T) {
	udpEcho := hStartUDPEcho(t)
	serverTLS, clientTLS, _, _ := hHysteria2Certificate(t)
	for name, proxy := range map[string][2]string{
		"hysteria2":   {`"type": "hysteria2", "users": [{"password": "secret"}], ` + serverTLS, `"type": "hysteria2", "password": "secret", ` + clientTLS},
		"shadowsocks": {`"type": "shadowsocks", "method": "aes-128-gcm", "password": "secret"`, `"type": "shadowsocks", "method": "aes-128-gcm", "password": "secret"`},
	} {
		for allowed, works := range map[string]bool{"127.0.0.0/8": true, "192.0.2.0/24": false} {
			t.Run(name+" "+allowed, func(t *testing.T) {
				port, socksPort := hFreePort(t), hFreeTCPPort(t)
				hStartInteropBox(t, `{"log": {"disabled": true}, "outbounds": [{"type": "direct"}], "inbounds": [{"listen": "127.0.0.1", "listen_port": `+strconv.Itoa(port)+`,
					"allowed_source_ips": ["`+allowed+`"], "private_source_only": true, `+proxy[0]+`}]}`, nil)
				hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(socksPort)+`}],
					"outbounds": [{"server": "127.0.0.1", "server_port": `+strconv.Itoa(port)+`, `+proxy[1]+`}]}`, nil)
				if works {
					hShadowQUICUDPEcho(t, socksPort, []int{10, 1000}, udpEcho)
					return
				}
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				conn, err := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(socksPort)), socks.Version5, "", "").ListenPacket(ctx, M.ParseSocksaddr(udpEcho))
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = conn.WriteTo([]byte("x"), M.ParseSocksaddr(udpEcho))
				conn.SetReadDeadline(time.Now().Add(time.Second))
				_, _, err = conn.ReadFrom(make([]byte, 10))
				require.Error(t, err)
			})
		}
	}
}
