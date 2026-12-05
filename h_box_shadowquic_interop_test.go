//go:build with_shadowquic && with_quic

package box_test

import (
	"net"
	"os"
	"strconv"
	"testing"
)

// TCP and UDP through a real ShadowQUIC server, both ways of carrying UDP. The server is not in
// sing-box: HIDDIFY_SHADOWQUIC_SERVER=host:port names one (the reference server, or mihomo's
// shadowquic listener) with user hiddify / hiddify-test, jls upstream www.example.com, that
// may reach 127.0.0.1.
func TestH_ShadowQUICInterop(t *testing.T) {
	server := os.Getenv("HIDDIFY_SHADOWQUIC_SERVER")
	if server == "" {
		t.Skip("HIDDIFY_SHADOWQUIC_SERVER not set")
	}
	host, port := hSplitHostPort(t, server)
	echoAddress := hStartEcho(t)
	udpEchoAddress := hStartUDPEcho(t)
	for _, variant := range []struct{ name, extra string }{
		{"datagram", ``},
		{"stream", `, "udp_over_stream": true, "congestion_control": "cubic"`},
	} {
		t.Run(variant.name, func(t *testing.T) {
			mixedPort := hFreeTCPPort(t)
			hStartInteropBox(t, `{
				"log": {"disabled": true},
				"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
				"outbounds": [{"type": "shadowquic", "server": "`+host+`", "server_port": `+port+`,
					"username": "hiddify", "password": "hiddify-test", "server_name": "www.example.com", "alpn": ["h3"]`+variant.extra+`}]
			}`, nil)
			hEchoThroughSOCKS(t, mixedPort, echoAddress)
			hUDPEchoThroughSOCKS(t, mixedPort, udpEchoAddress)
		})
	}
}

func hSplitHostPort(t *testing.T, address string) (string, string) {
	t.Helper()
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		t.Fatal(err)
	}
	return host, port
}
