//go:build with_wireguard

package box_test

import (
	"net"
	"strconv"
	"testing"

	"github.com/stretchr/testify/require"
)

// The names of the setting here and in GFW-knocker's Xray-core make a tunnel that goes on from new local ports, with a
// server that knows nothing of it (hiddify-core#317).
func TestH_WireGuardPortRotation(t *testing.T) {
	serverPrivate, serverPublic := hWireGuardKey(t)
	clientPrivate, clientPublic := hWireGuardKey(t)
	echo, udpEcho := hStartEcho(t), hStartUDPEcho(t)
	_, echoPort, err := net.SplitHostPort(echo)
	require.NoError(t, err)
	_, udpEchoPort, err := net.SplitHostPort(udpEcho)
	require.NoError(t, err)
	serverPort := hFreeUDPPort(t)
	hStartInteropBox(t, `{"log": {"disabled": true},
		"endpoints": [{"type": "wireguard", "tag": "server", "address": ["10.77.0.1/32"], "private_key": "`+serverPrivate+`", "listen_port": `+strconv.Itoa(serverPort)+`,
			"peers": [{"public_key": "`+clientPublic+`", "allowed_ips": ["10.77.0.2/32"]}]}],
		"outbounds": [{"type": "direct"}],
		"route": {"rules": [{"inbound": ["server"], "action": "route-options", "override_address": "127.0.0.1"}]}}`, nil)

	// between the two, to see the ports
	relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer relay.Close()
	ports := make(chan int, 1)
	go func() {
		links := map[int]*net.UDPConn{}
		defer func() {
			for _, link := range links {
				link.Close()
			}
			ports <- len(links)
		}()
		buffer := make([]byte, 65535)
		for {
			n, from, err := relay.ReadFromUDP(buffer)
			if err != nil {
				return
			}
			link := links[from.Port]
			if link == nil {
				if link, err = net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: serverPort}); err != nil {
					return
				}
				links[from.Port] = link
				go func() {
					reply := make([]byte, 65535)
					for {
						n, err := link.Read(reply)
						if err != nil {
							return
						}
						relay.WriteToUDP(reply[:n], from)
					}
				}()
			}
			link.Write(buffer[:n])
		}
	}()

	mixedPort := hFreeTCPPort(t)
	hStartInteropBox(t, `{"log": {"disabled": true},
		"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
		"endpoints": [{"type": "wireguard", "tag": "client", "address": ["10.77.0.2/32"], "private_key": "`+clientPrivate+`", "wrotation": 100,
			"peers": [{"address": "127.0.0.1", "port": `+strconv.Itoa(relay.LocalAddr().(*net.UDPAddr).Port)+`, "public_key": "`+serverPublic+`", "allowed_ips": ["0.0.0.0/0"]}]}],
		"route": {"final": "client"}}`, nil)
	for range 20 {
		hEchoThroughSOCKS(t, mixedPort, net.JoinHostPort("198.51.100.7", echoPort))
		hUDPEchoThroughSOCKS(t, mixedPort, net.JoinHostPort("198.51.100.7", udpEchoPort))
	}
	relay.Close()
	require.GreaterOrEqual(t, <-ports, 5)
}
