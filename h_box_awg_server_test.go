//go:build with_awg && with_wireguard

package box_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// An AmneziaWG server routes the TCP and UDP connections of its peers without a system interface, with the
// peer's user name, and a client takes no connection from its server.
func TestH_AwgServerRoutesItsPeers(t *testing.T) {
	tcpEcho, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer tcpEcho.Close()
	go func() {
		for {
			conn, acceptErr := tcpEcho.Accept()
			if acceptErr != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	udpEcho, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer udpEcho.Close()
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, from, readErr := udpEcho.ReadFrom(buffer)
			if readErr != nil {
				return
			}
			udpEcho.WriteTo(buffer[:n], from)
		}
	}()
	tcpPort, udpPort := M.SocksaddrFromNet(tcpEcho.Addr()).Port, M.SocksaddrFromNet(udpEcho.LocalAddr()).Port

	serverKey, _ := wgtypes.GeneratePrivateKey()
	aliceKey, _ := wgtypes.GeneratePrivateKey()
	bobKey, _ := wgtypes.GeneratePrivateKey()
	serverPort := hFreeUDPPort(t)
	const awg = `"awg": {"jc": 3, "jmin": 40, "jmax": 70, "s1": 15, "s2": 18, "s4": 20, "h1": "1111111", "h2": "2222222", "h3": "3333333", "h4": "4444444-5555555"}`
	server, loaded := hStartBox(t, `{
		"log": {"disabled": true},
		"endpoints": [{
			"type": "awg", "tag": "server", "address": ["10.9.0.1/24"], "private_key": "`+serverKey.String()+`",
			"listen_port": `+strconv.Itoa(serverPort)+`, `+awg+`,
			"peers": [
				{"name": "alice", "public_key": "`+aliceKey.PublicKey().String()+`", "allowed_ips": ["10.9.0.2/32"]},
				{"public_key": "`+bobKey.PublicKey().String()+`", "allowed_ips": ["10.9.0.3/32"]}
			]
		}],
		"outbounds": [{"type": "direct", "tag": "direct"}],
		"route": {"rules": [{"auth_user": ["alice"], "outbound": "direct"}, {"action": "reject"}]}
	}`).Outbound().Outbound("server")
	require.True(t, loaded)
	client := func(key wgtypes.Key, address string) adapter.Outbound {
		endpoint, loaded := hStartBox(t, `{
			"log": {"disabled": true},
			"endpoints": [{
				"type": "awg", "tag": "client", "address": ["`+address+`/32"], "private_key": "`+key.String()+`", `+awg+`,
				"peers": [{"address": "127.0.0.1", "port": `+strconv.Itoa(serverPort)+`, "public_key": "`+serverKey.PublicKey().String()+`", "allowed_ips": ["0.0.0.0/0"]}]
			}]
		}`).Outbound().Outbound("client")
		require.True(t, loaded)
		return endpoint
	}
	alice, bob := client(aliceKey, "10.9.0.2"), client(bobKey, "10.9.0.3")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	exchange := func(conn net.Conn, payload []byte) error {
		defer conn.Close()
		conn.SetDeadline(time.Now().Add(10 * time.Second))
		go conn.Write(payload)
		reply := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, reply); err != nil {
			return err
		}
		if !bytes.Equal(reply, payload) {
			return io.ErrUnexpectedEOF
		}
		return nil
	}
	conn, err := alice.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("10.9.0.1", tcpPort))
	require.NoError(t, err, "the server's own address is its 127.0.0.1")
	require.NoError(t, exchange(conn, bytes.Repeat([]byte("amnezia "), 512<<10)))
	conn, err = alice.DialContext(ctx, N.NetworkUDP, M.ParseSocksaddrHostPort("10.9.0.1", udpPort))
	require.NoError(t, err)
	require.NoError(t, exchange(conn, []byte("a datagram")))

	if conn, err = bob.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort("10.9.0.1", tcpPort)); err == nil {
		require.Error(t, exchange(conn, []byte("ping")), "bob has no user name: the rules reject him")
	}

	refused, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	_, err = server.DialContext(refused, N.NetworkTCP, M.ParseSocksaddrHostPort("10.9.0.2", tcpPort))
	require.Error(t, err, "a client takes no connection from its server")
}
