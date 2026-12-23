package finalmask

import (
	"context"
	"net"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/pion/turn/v4"
	"github.com/stretchr/testify/require"
)

const hXMCProfile = `{"username":"Steve","uuid":"8667ba71-b85a-4004-af54-457a9734eed7","texturesValue":"dg==","texturesSignature":"cw=="}`

// The masks and settings of Xray-core v26.12: turn, proxy-protocol, the xdns alphabet and xmc's
// paddings, channels, protocol version and Yggdrasil login.
func TestH_FinalMaskXray2612Settings(t *testing.T) {
	turnSettings := func(server string) string {
		return `{"udp":[{"type":"turn","settings":{"servers":[{"server":"` + server + `","username":"u","password":"p"}]}}]}`
	}
	for _, content := range []string{
		turnSettings("turn:192.0.2.1:3478?transport=udp"),
		turnSettings("turn.example.com"),
		`{"tcp":[{"type":"proxy-protocol"}]}`,
		`{"tcp":[{"type":"proxy-protocol","settings":{"version":1}}]}`,
		`{"tcp":[{"type":"xmc","settings":{"password":"p","profiles":[` + hXMCProfile + `],"noPadding":true}}]}`,
		`{"tcp":[{"type":"xmc","settings":{"yggdrasil":{"api":"https://skin.example.com/api/yggdrasil","username":"u","password":"p"}}}]}`,
	} {
		masks, err := Build(parseOptions(t, content))
		require.NoError(t, err, content)
		require.Equal(t, strings.Contains(content, "udp"), masks.HasUDP(), content)
	}
	for _, content := range []string{
		`{"udp":[{"type":"turn","settings":{"servers":[]}}]}`,
		turnSettings("turns:192.0.2.1"),
		turnSettings("stun:192.0.2.1"),
		`{"udp":[{"type":"turn","settings":{"servers":[{"server":"192.0.2.1"}]}}]}`,
		`{"tcp":[{"type":"proxy-protocol","settings":{"version":3}}]}`,
		`{"tcp":[{"type":"xmc","settings":{"password":"p","profiles":[` + hXMCProfile + `],"protocolVersion":1}}]}`,
		`{"tcp":[{"type":"xmc","settings":{"yggdrasil":{"api":"ftp://skin.example.com"}}}]}`,
	} {
		_, err := Build(parseOptions(t, content))
		require.Error(t, err, content)
	}
}

// turn relays the flow through a TURN server, which the mask reaches through the dialer; the
// destination sees the relay.
func TestH_FinalMaskTURN(t *testing.T) {
	listener, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	server, err := turn.NewServer(turn.ServerConfig{
		Realm: "example.com",
		AuthHandler: func(name, realm string, _ net.Addr) ([]byte, bool) {
			return turn.GenerateAuthKey(name, realm, "secret"), name == "user"
		},
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn:            listener,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{RelayAddress: net.IPv4(127, 0, 0, 1), Address: "127.0.0.1"},
		}},
	})
	require.NoError(t, err)
	defer server.Close()
	echo, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer echo.Close()
	go func() {
		p := make([]byte, 2048)
		for {
			n, from, err := echo.ReadFrom(p)
			if err != nil {
				return
			}
			echo.WriteTo(p[:n], from)
		}
	}()

	masks, err := Build(parseOptions(t, `{"udp":[{"type":"turn","settings":{"servers":[{"server":"`+listener.LocalAddr().String()+`","username":"user","password":"secret"}],"timeout":2000}}]}`))
	require.NoError(t, err)
	relay, destination := M.SocksaddrFromNet(listener.LocalAddr()), M.SocksaddrFromNet(echo.LocalAddr())
	var relayDials, otherDials atomic.Int32
	count := func(address M.Socksaddr) {
		if address == relay {
			relayDials.Add(1)
		} else {
			otherDials.Add(1)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := masks.DialContext(ctx, N.NetworkUDP, destination, func(ctx context.Context, network string, address M.Socksaddr) (net.Conn, error) {
		count(address)
		return N.SystemDialer.DialContext(ctx, network, address)
	}, func(ctx context.Context, address M.Socksaddr) (net.PacketConn, error) {
		count(address)
		return listenPacket(ctx, address)
	})
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("through the relay"))
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	p := make([]byte, 64)
	n, err := conn.Read(p)
	require.NoError(t, err)
	require.Equal(t, "through the relay", string(p[:n]))
	require.Positive(t, relayDials.Load(), "the TURN server is dialed through the dialer")
	require.Zero(t, otherDials.Load(), "nothing is dialed to the destination itself")
}

// proxy-protocol puts the header before the stream, and its server reads the address from it.
func TestH_FinalMaskProxyProtocol(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	for _, version := range []string{"1", "2"} {
		masks, err := Build(parseOptions(t, `{"tcp":[{"type":"proxy-protocol","settings":{"version":`+version+`}}]}`))
		require.NoError(t, err)
		client, err := dial(t.Context(), masks, N.NetworkTCP, M.SocksaddrFromNet(listener.Addr()))
		require.NoError(t, err)
		raw, err := listener.Accept()
		require.NoError(t, err)
		server, err := masks.WrapConnServer(raw)
		require.NoError(t, err)
		_, err = client.Write([]byte("hello"))
		require.NoError(t, err)
		p := make([]byte, 5)
		_, err = readFull(server, p)
		require.NoError(t, err)
		require.Equal(t, "hello", string(p))
		require.Equal(t, client.LocalAddr().String(), server.RemoteAddr().String())
		client.Close()
		server.Close()
	}
}

// A dialer is forgotten with the options that stand for it, and two never share a name.
func TestH_DialerSockopt(t *testing.T) {
	count := func() (n int) {
		dialers.Range(func(any, any) bool { n++; return true })
		return
	}
	runtime.GC()
	time.Sleep(10 * time.Millisecond)
	before := count()
	first, second := dialerSockopt(N.SystemDialer.DialContext, listenPacket), dialerSockopt(N.SystemDialer.DialContext, listenPacket)
	require.NotEqual(t, first.Interface, second.Interface)
	require.GreaterOrEqual(t, count(), 2)
	runtime.KeepAlive(first)
	runtime.KeepAlive(second)
	require.Eventually(t, func() bool {
		runtime.GC()
		return count() <= before
	}, 5*time.Second, 10*time.Millisecond)
}
