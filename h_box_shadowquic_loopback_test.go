//go:build with_shadowquic && with_quic

package box_test

import (
	"bytes"
	"context"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

// hShadowQUICServer starts a box with a ShadowQUIC inbound that imitates upstream and routes to
// direct, and returns its port.
func hShadowQUICServer(t *testing.T, upstream string, extra string) int {
	t.Helper()
	port := hJuicityFreePort(t)
	hStartInteropBox(t, `{
		"log": {"disabled": true},
		"inbounds": [{"type": "shadowquic", "tag": "sq-in", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(port)+`,
			"users": [{"username": "hiddify", "password": "hiddify-test"}],
			"jls_upstream": {"address": "`+upstream+`", "server_name": "www.example.com"}`+extra+`}],
		"outbounds": [{"type": "direct"}]
	}`, nil)
	return port
}

func hShadowQUICClient(t *testing.T, serverPort int, password string, extra string) int {
	t.Helper()
	mixedPort := hFreeTCPPort(t)
	hStartInteropBox(t, `{
		"log": {"disabled": true},
		"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
		"outbounds": [{"type": "shadowquic", "server": "127.0.0.1", "server_port": `+strconv.Itoa(serverPort)+`,
			"username": "hiddify", "password": "`+password+`", "server_name": "www.example.com", "alpn": ["h3"]`+extra+`}]
	}`, nil)
	return mixedPort
}

// TCP and UDP between the ShadowQUIC outbound and inbound, UDP in datagrams and in streams, and
// with the other congestion controls.
func TestH_ShadowQUIC(t *testing.T) {
	echoAddress := hStartEcho(t)
	udpEchoAddress := hStartUDPEcho(t)
	// a QUIC datagram has to fit one packet, and ShadowQUIC does not fragment: in datagram mode
	// a UDP packet of more than about 1200 bytes is dropped, as with the reference programs
	small, large := []int{1, 600, 1200}, []int{1, 600, 1200, 1400, 8000}
	for _, variant := range []struct {
		name, server, client string
		sizes                []int
	}{
		{"datagram", ``, ``, small},
		{"stream", ``, `, "udp_over_stream": true`, large},
		{"cubic", `, "congestion_control": "cubic"`, `, "congestion_control": "new_reno", "udp_over_stream": true`, large},
		{"zero-rtt", `, "zero_rtt_handshake": true`, `, "zero_rtt_handshake": true`, small},
	} {
		t.Run(variant.name, func(t *testing.T) {
			serverPort := hShadowQUICServer(t, "127.0.0.1:9", variant.server)
			mixedPort := hShadowQUICClient(t, serverPort, "hiddify-test", variant.client)
			hEchoThroughSOCKS(t, mixedPort, echoAddress)
			hShadowQUICUDPEcho(t, mixedPort, variant.sizes, udpEchoAddress, hStartUDPEcho(t))
			hEchoThroughSOCKS(t, mixedPort, echoAddress) // again, on the same QUIC connection
		})
	}
}

// A client with a wrong password gets no proxy: the server forwards its packets to the upstream
// it imitates.
func TestH_ShadowQUICWrongPasswordGoesUpstream(t *testing.T) {
	upstream, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer upstream.Close()
	var forwarded atomic.Int64
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, _, err := upstream.ReadFrom(buffer)
			if err != nil {
				return
			}
			forwarded.Add(int64(n))
		}
	}()
	serverPort := hShadowQUICServer(t, upstream.LocalAddr().String(), ``)
	mixedPort := hShadowQUICClient(t, serverPort, "wrong-password", ``)
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(mixedPort)), socks.Version5, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(hStartEcho(t)))
	if err == nil {
		conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = conn.Write([]byte("hello"))
		reply := make([]byte, 5)
		_, err = conn.Read(reply)
		conn.Close()
	}
	require.Error(t, err, "a wrong password reached the echo server")
	require.Positive(t, forwarded.Load(), "nothing was forwarded to the upstream")
}

// hShadowQUICUDPEcho is hUDPEchoThroughSOCKS with the packet sizes given.
func hShadowQUICUDPEcho(t *testing.T, proxyPort int, sizes []int, echoAddresses ...string) {
	t.Helper()
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(proxyPort)), socks.Version5, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := client.ListenPacket(ctx, M.ParseSocksaddr(echoAddresses[0]))
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	reply := make([]byte, 65535)
	for _, echoAddress := range echoAddresses {
		destination := M.ParseSocksaddr(echoAddress)
		for _, size := range sizes {
			payload := bytes.Repeat([]byte{byte(size)}, size)
			_, err = conn.WriteTo(payload, destination)
			require.NoError(t, err)
			n, from, err := conn.ReadFrom(reply)
			require.NoError(t, err, "size %d to %s", size, echoAddress)
			require.Equal(t, payload, reply[:n])
			require.Equal(t, destination.AddrPort(), M.SocksaddrFromNet(from).Unwrap().AddrPort())
		}
	}
}
