//go:build with_quic && with_wireguard

package box_test

import (
	"net"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// hCuttingUDPRelay forwards UDP to port as a filter that lets only the first packets of each flow through to the server.
func hCuttingUDPRelay(t *testing.T, port int, most int) (relayPort int, flows func() int) {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	type flow struct {
		*net.UDPConn
		packets int
	}
	var access sync.Mutex
	all := map[string]*flow{}
	t.Cleanup(func() {
		listener.Close()
		access.Lock()
		defer access.Unlock()
		for _, one := range all {
			one.Close()
		}
	})
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, from, err := listener.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			access.Lock()
			one := all[from.String()]
			if one == nil {
				upstream, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
				if err != nil {
					access.Unlock()
					continue
				}
				one = &flow{UDPConn: upstream}
				all[from.String()] = one
				go func() {
					reply := make([]byte, 65535)
					for {
						n, err := upstream.Read(reply)
						if err != nil {
							return
						}
						listener.WriteToUDP(reply[:n], from)
					}
				}()
			}
			one.packets++
			pass := one.packets <= most
			access.Unlock()
			if pass {
				one.Write(buffer[:n])
			}
		}
	}()
	return listener.LocalAddr().(*net.UDPAddr).Port, func() int {
		access.Lock()
		defer access.Unlock()
		return len(all)
	}
}

const hPacketLocal = `"finalmask": {"udp": [{"type": "udphop", "settings": {"mode": "packetLocal", "packets": "4-8", "packetsReceived": "20-30", "resendAfter": "300-400"}}]}`

// Hysteria2, TUIC, XHTTP over HTTP/3 and WireGuard work through a filter that cuts a flow after 12 packets, with servers that know nothing of
// it (hiddify-core#319).
func TestH_UDPHopPacketLocalThroughFilter(t *testing.T) {
	echo, udpEcho := hStartEcho(t), hStartUDPEcho(t)
	_, echoPort, err := net.SplitHostPort(echo)
	require.NoError(t, err)
	_, udpEchoPort, err := net.SplitHostPort(udpEcho)
	require.NoError(t, err)

	t.Run("hysteria2", func(t *testing.T) {
		serverTLS, clientTLS, _, _ := hHysteria2Certificate(t)
		port, flows := hCuttingUDPRelay(t, hHysteria2ObfsServer(t, serverTLS, `"up_mbps": 0`), 12)
		socksPort := hHysteria2ObfsClient(t, port, clientTLS, hPacketLocal)
		for range 10 {
			hEchoThroughSOCKS(t, socksPort, echo)
			hShadowQUICUDPEcho(t, socksPort, []int{100, 1200, 3000}, udpEcho)
		}
		require.Greater(t, flows(), 5)
	})
	for name, proxy := range map[string]string{
		"tuic":  `"type": "tuic", "uuid": "` + hInteropUUID + `", "password": "secret"`,
		"xhttp": `"type": "vless", "uuid": "` + hInteropUUID + `", "transport": {"type": "xhttp", "path": "/x"}`,
	} {
		t.Run(name, func(t *testing.T) {
			serverTLS, clientTLS, _, _ := hHysteria2Certificate(t)
			inbound := `"type": "tuic", "users": [{"uuid": "` + hInteropUUID + `", "password": "secret"}]`
			if name == "xhttp" {
				inbound = `"type": "vless", "users": [{"uuid": "` + hInteropUUID + `"}], "transport": {"type": "xhttp", "path": "/x"}`
			}
			server, socksPort := hFreeUDPPort(t), hFreeTCPPort(t)
			hStartInteropBox(t, `{"log": {"disabled": true}, "outbounds": [{"type": "direct"}], "inbounds": [{"listen": "127.0.0.1", "listen_port": `+strconv.Itoa(server)+`, `+inbound+`, `+serverTLS+`}]}`, nil)
			port, flows := hCuttingUDPRelay(t, server, 12)
			hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(socksPort)+`}],
				"outbounds": [{"server": "127.0.0.1", "server_port": `+strconv.Itoa(port)+`, `+proxy+`, `+clientTLS+`, `+hPacketLocal+`}]}`, nil)
			for range 10 {
				hEchoThroughSOCKS(t, socksPort, echo)
				hShadowQUICUDPEcho(t, socksPort, []int{100, 1200}, udpEcho)
			}
			require.Greater(t, flows(), 5)
		})
	}
	t.Run("wireguard", func(t *testing.T) {
		serverKey, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		clientKey, err := wgtypes.GeneratePrivateKey()
		require.NoError(t, err)
		server, socksPort := hFreeUDPPort(t), hFreeTCPPort(t)
		hStartBox(t, `{"log": {"disabled": true}, "outbounds": [{"type": "direct", "tag": "direct"}], "endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.9.0.1/32"],
			"private_key": "`+serverKey.String()+`", "listen_port": `+strconv.Itoa(server)+`, "peers": [{"public_key": "`+clientKey.PublicKey().String()+`",
			"allowed_ips": ["10.9.0.2/32"]}]}]}`)
		port, flows := hCuttingUDPRelay(t, server, 12)
		hStartBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(socksPort)+`}],
			"endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.9.0.2/32"], "private_key": "`+clientKey.String()+`", "peers": [{"address": "127.0.0.1",
			"port": `+strconv.Itoa(port)+`, "public_key": "`+serverKey.PublicKey().String()+`", "allowed_ips": ["0.0.0.0/0"]}], `+hPacketLocal+`}], "route": {"final": "wg"}}`)
		for range 10 {
			hEchoThroughSOCKS(t, socksPort, "10.9.0.1:"+echoPort)
			hShadowQUICUDPEcho(t, socksPort, []int{100, 1200, 3000}, "10.9.0.1:"+udpEchoPort)
		}
		require.Greater(t, flows(), 5)
	})
}
