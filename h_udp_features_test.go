//go:build with_quic && with_wireguard

package box_test

import (
	"math/rand"
	"net"
	"strconv"
	"sync"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// hLossyUDPRelay forwards UDP to port, and loses the share given of the packets in each direction.
func hLossyUDPRelay(t *testing.T, port int, loss float64, delay time.Duration) (relayPort int, clients func() int) {
	t.Helper()
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	var access sync.Mutex
	upstreams := make(map[string]*net.UDPConn)
	t.Cleanup(func() {
		listener.Close()
		access.Lock()
		defer access.Unlock()
		for _, upstream := range upstreams {
			upstream.Close()
		}
	})
	pass := func(packet []byte, write func([]byte)) {
		if rand.Float64() < loss {
			return
		}
		packet = append([]byte(nil), packet...)
		if delay == 0 {
			write(packet)
			return
		}
		time.AfterFunc(delay, func() { write(packet) })
	}
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, from, err := listener.ReadFrom(buffer)
			if err != nil {
				return
			}
			access.Lock()
			upstream := upstreams[from.String()]
			if upstream == nil {
				upstream, err = net.DialUDP("udp", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
				if err != nil {
					access.Unlock()
					continue
				}
				upstreams[from.String()] = upstream
				go func() {
					reply := make([]byte, 65535)
					for {
						n, err := upstream.Read(reply)
						if err != nil {
							return
						}
						pass(reply[:n], func(packet []byte) { listener.WriteTo(packet, from) })
					}
				}()
			}
			access.Unlock()
			pass(buffer[:n], func(packet []byte) { upstream.Write(packet) })
		}
	}()
	return listener.LocalAddr().(*net.UDPAddr).Port, func() int {
		access.Lock()
		defer access.Unlock()
		return len(upstreams)
	}
}

var hUDPSizes = []int{1, 100, 639, 641, 1100, 1165, 1200, 1250, 1300, 1400, 1472, 3000, 4096}

// Hysteria2 takes UDP packets up to 4096 bytes. A larger one is lost, and ended the whole UDP session.
func TestH_Hysteria2TooLargeUDP(t *testing.T) {
	udpEcho := hStartUDPEcho(t)
	serverTLS, clientTLS, _, _ := hHysteria2Certificate(t)
	socksPort := hHysteria2ObfsClient(t, hHysteria2ObfsServer(t, serverTLS, `"up_mbps": 0`), clientTLS, `"up_mbps": 0`)
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(socksPort)), socks.Version5, "", "")
	destination := M.ParseSocksaddr(udpEcho)
	conn, err := client.ListenPacket(t.Context(), destination)
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	reply := make([]byte, 65535)
	for _, size := range []int{100, 200} {
		_, err = conn.WriteTo(make([]byte, 5000), destination)
		require.NoError(t, err)
		_, err = conn.WriteTo(make([]byte, size), destination)
		require.NoError(t, err)
		n, _, err := conn.ReadFrom(reply)
		require.NoError(t, err)
		require.Equal(t, size, n)
	}
}

// UDP packets of all sizes, and TCP, through each obfuscation of Hysteria2.
func TestH_Hysteria2ObfsUDPSizes(t *testing.T) {
	echo, udpEcho := hStartEcho(t), hStartUDPEcho(t)
	serverTLS, clientTLS, _, _ := hHysteria2Certificate(t)
	for name, obfs := range map[string][2]string{
		"plain":            {`"up_mbps": 0`, `"up_mbps": 0`},
		"no chrome parrot": {`"up_mbps": 0`, `"disable_chrome_parrot": true`},
		"salamander":       {`"obfs": {"type": "salamander", "password": "o"}`, `"obfs": {"type": "salamander", "password": "o"}`},
		"gecko":            {`"obfs": {"type": "gecko", "password": "o"}`, `"obfs": {"type": "gecko", "password": "o"}`},
		"webrtc":           {hWebRTCObfs, hWebRTCObfs},
		// the password of the connection is that of the obfuscation
		"webrtc without password": {`"obfs": {"type": "webrtc", "password": "secret"}`, `"obfs": {"type": "webrtc"}`},
		"tsudoku":                 {`"finalmask": ` + hTsudokuUDP, `"finalmask": ` + hTsudokuUDP},
	} {
		t.Run(name, func(t *testing.T) {
			socksPort := hHysteria2ObfsClient(t, hHysteria2ObfsServer(t, serverTLS, obfs[0]), clientTLS, obfs[1])
			hEchoThroughSOCKS(t, socksPort, echo)
			hShadowQUICUDPEcho(t, socksPort, hUDPSizes, udpEcho)
		})
	}
}

func TestH_Hysteria2WebRTCOnABadLine(t *testing.T) {
	echo := hStartEcho(t)
	serverTLS, clientTLS, _, _ := hHysteria2Certificate(t)
	port, _ := hLossyUDPRelay(t, hHysteria2ObfsServer(t, serverTLS, hWebRTCObfs), 0.05, 20*time.Millisecond)
	socksPort := hHysteria2ObfsClient(t, port, clientTLS, hWebRTCObfs)
	for range 5 {
		hEchoThroughSOCKS(t, socksPort, echo)
	}
}

// Each new port makes a call of its own; the connection inside stays.
func TestH_Hysteria2WebRTCPortHopping(t *testing.T) {
	echo, udpEcho := hStartEcho(t), hStartUDPEcho(t)
	serverTLS, clientTLS, _, _ := hHysteria2Certificate(t)
	server := hHysteria2ObfsServer(t, serverTLS, hWebRTCObfs)
	var ports string
	var used []func() int
	for i := range 4 {
		port, clients := hLossyUDPRelay(t, server, 0, 0)
		if i > 0 {
			ports += ", "
		}
		ports += `"` + strconv.Itoa(port) + ":" + strconv.Itoa(port) + `"`
		used = append(used, clients)
	}
	socksPort := hFreeTCPPort(t)
	hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(socksPort)+`}],
		"outbounds": [{"type": "hysteria2", "server": "127.0.0.1", "server_ports": [`+ports+`], "hop_interval": "5s", "password": "secret", `+clientTLS+`, `+hWebRTCObfs+`}]}`, nil)
	for start := time.Now(); time.Since(start) < 22*time.Second; time.Sleep(200 * time.Millisecond) {
		hEchoThroughSOCKS(t, socksPort, echo)
		hShadowQUICUDPEcho(t, socksPort, []int{100, 1400}, udpEcho)
	}
	var hops int
	for _, clients := range used {
		if clients() > 0 {
			hops++
		}
	}
	require.Greater(t, hops, 1)
}

// WireGuard in each mask for UDP, and with what only its client has.
func TestH_WireGuardMasks(t *testing.T) {
	// the server's tunnel address leads to its own machine
	echo := "10.9.0.1:" + strconv.Itoa(int(M.ParseSocksaddr(hStartEcho(t)).Port))
	udpEcho := "10.9.0.1:" + strconv.Itoa(int(M.ParseSocksaddr(hStartUDPEcho(t)).Port))
	mask := func(kind string, settings string) string {
		return `, "finalmask": {"udp": [{"type": "` + kind + `", "settings": ` + settings + `}]}`
	}
	webrtc, tsudoku := mask("webrtc", `{"password": "o"}`), mask("tsudoku", `{"password": "`+hInteropUUID+`"}`)
	for name, more := range map[string][2]string{
		"plain":         {},
		"webrtc":        {webrtc, webrtc},
		"tsudoku":       {tsudoku, tsudoku},
		"port rotation": {"", `, "port_rotation": 20`},
		"noise":         {"", mask("noise", `{"noise": [{"gen": "stun", "count": 2}, {"gen": "srtp", "count": 3}, {"gen": "quicinit"}]}`)},
	} {
		t.Run(name, func(t *testing.T) {
			serverKey, err := wgtypes.GeneratePrivateKey()
			require.NoError(t, err)
			clientKey, err := wgtypes.GeneratePrivateKey()
			require.NoError(t, err)
			server, socksPort := hFreeUDPPort(t), hFreeTCPPort(t)
			hStartBox(t, `{"log": {"disabled": true}, "outbounds": [{"type": "direct", "tag": "direct"}], "endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.9.0.1/32"],
				"private_key": "`+serverKey.String()+`", "listen_port": `+strconv.Itoa(server)+`, "peers": [{"public_key": "`+clientKey.PublicKey().String()+`",
				"allowed_ips": ["10.9.0.2/32"]}]`+more[0]+`}]}`)
			port, clients := hLossyUDPRelay(t, server, 0, 0)
			hStartBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(socksPort)+`}],
				"endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.9.0.2/32"], "private_key": "`+clientKey.String()+`", "peers": [{"address": "127.0.0.1",
				"port": `+strconv.Itoa(port)+`, "public_key": "`+serverKey.PublicKey().String()+`", "allowed_ips": ["0.0.0.0/0"]}]`+more[1]+`}], "route": {"final": "wg"}}`)
			for range 3 {
				hEchoThroughSOCKS(t, socksPort, echo)
				hShadowQUICUDPEcho(t, socksPort, []int{100, 1200, 1400, 3000}, udpEcho)
				time.Sleep(100 * time.Millisecond) // ports change at most once in 40 ms
			}
			if name == "port rotation" {
				require.Greater(t, clients(), 2)
			}
		})
	}
}
