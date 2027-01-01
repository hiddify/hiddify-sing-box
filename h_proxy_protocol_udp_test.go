//go:build with_quic

package box_test

import (
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/require"
)

// hStartUDPRelay passes the packets of one client on to server from a port of its own, as Hiddify Gate does, and says
// before the first answer that client is who sends them.
func hStartUDPRelay(t *testing.T, server int, client string) int {
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { front.Close() })
	back, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: server})
	require.NoError(t, err)
	t.Cleanup(func() { back.Close() })
	var announcement []byte
	if client != "" {
		announcement, err = (&proxyproto.Header{
			Version: 2, Command: proxyproto.PROXY, TransportProtocol: proxyproto.UDPv4,
			SourceAddr:      net.UDPAddrFromAddrPort(netip.MustParseAddrPort(client)),
			DestinationAddr: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:443")),
		}).Format()
		require.NoError(t, err)
	}
	answered := make(chan struct{})
	from := make(chan *net.UDPAddr, 1)
	go func() {
		p := make([]byte, 65536)
		for first := true; ; first = false {
			n, addr, err := front.ReadFromUDP(p)
			if err != nil {
				return
			}
			if first {
				from <- addr
			}
			select {
			case <-answered:
			default:
				if announcement != nil {
					_, _ = back.Write(announcement)
				}
			}
			_, _ = back.Write(p[:n])
		}
	}()
	go func() {
		to := <-from
		p := make([]byte, 65536)
		for first := true; ; first = false {
			n, err := back.Read(p)
			if err != nil {
				return
			}
			if first {
				close(answered)
			}
			_, _ = front.WriteToUDP(p[:n], to)
		}
	}()
	return front.LocalAddr().(*net.UDPAddr).Port
}

// Behind a relay the routing rules and allowed_source_ips see the client that the relay names, and the relay without it.
func TestH_ProxyProtocolUDP(t *testing.T) {
	udpEcho := hStartUDPEcho(t)
	serverTLS, clientTLS, _, _ := hHysteria2Certificate(t)
	const uuid = "7b1c0c5e-52d3-4b7c-9d39-0d7c3f8f7a11"
	rule := `"route": {"rules": [{"source_ip_cidr": ["198.51.100.0/24"], "invert": true, "action": "reject"}]}, `
	for name, proxy := range map[string][2]string{
		"hysteria2": {`"type": "hysteria2", "users": [{"password": "secret"}], ` + serverTLS, `"type": "hysteria2", "password": "secret", ` + clientTLS},
		"obfs": {
			`"type": "hysteria2", "obfs": {"type": "salamander", "password": "hidden"}, "users": [{"password": "secret"}], ` + serverTLS,
			`"type": "hysteria2", "obfs": {"type": "salamander", "password": "hidden"}, "password": "secret", ` + clientTLS,
		},
		"tuic": {`"type": "tuic", "users": [{"uuid": "` + uuid + `", "password": "secret"}], ` + serverTLS, `"type": "tuic", "uuid": "` + uuid + `", "password": "secret", ` + clientTLS},
	} {
		for _, test := range []struct {
			name, route, listen, client string
			works                       bool
		}{
			{"rule", rule, "", "198.51.100.7:1234", true},
			{"rule, another client", rule, "", "203.0.113.7:1234", false},
			{"rule, nobody named", rule, "", "", false},
			{"allowed", "", `"allowed_source_ips": ["198.51.100.0/24"], `, "198.51.100.7:1234", true},
			{"not allowed", "", `"allowed_source_ips": ["198.51.100.0/24"], `, "203.0.113.7:1234", false},
		} {
			t.Run(name+" "+test.name, func(t *testing.T) {
				port, socksPort := hFreePort(t), hFreeTCPPort(t)
				hStartInteropBox(t, `{"log": {"disabled": true}, `+test.route+`"outbounds": [{"type": "direct"}], "inbounds": [{"listen": "127.0.0.1", "listen_port": `+strconv.Itoa(port)+`,
					"proxy_protocol": true, `+test.listen+proxy[0]+`}]}`, nil)
				hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(socksPort)+`}],
					"outbounds": [{"server": "127.0.0.1", "server_port": `+strconv.Itoa(hStartUDPRelay(t, port, test.client))+`, `+proxy[1]+`}]}`, nil)
				if test.works {
					hShadowQUICUDPEcho(t, socksPort, []int{10, 1000}, udpEcho)
					return
				}
				conn, err := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(socksPort)), socks.Version5, "", "").ListenPacket(t.Context(), M.ParseSocksaddr(udpEcho))
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = conn.WriteTo([]byte("x"), M.ParseSocksaddr(udpEcho))
				_ = conn.SetReadDeadline(time.Now().Add(time.Second))
				_, _, err = conn.ReadFrom(make([]byte, 10))
				require.Error(t, err)
			})
		}
	}
}
