//go:build with_openvpn && with_awg && with_wireguard

package box_test

import (
	std_bufio "bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"

	"github.com/stretchr/testify/require"
)

// handshakes are the times of the last handshakes of a server's peers, by public key.
func (s *hLiveServer) handshakes() map[string]string {
	s.Helper()
	server, _ := s.box.Outbound().Outbound("in")
	state, err := server.(interface{ IpcGet() (string, error) }).IpcGet()
	require.NoError(s, err)
	times := make(map[string]string)
	var key string
	for line := range strings.SplitSeq(state, "\n") {
		name, value, _ := strings.Cut(line, "=")
		switch name {
		case "public_key":
			key = value
		case "last_handshake_time_sec", "last_handshake_time_nsec":
			times[key] += value + " "
		}
	}
	return times
}

func hPeerHex(u hLiveUser) string {
	key := hPeerKey(u.uuid).PublicKey()
	return fmt.Sprintf("%x", key[:])
}

func (s *hLiveServer) gone(conn net.Conn, echo *hLiveEcho, stay int32, message string) {
	s.Helper()
	echo.waitOpen(s.T, stay, message)
	require.Error(s, hExchange(conn, 100), message)
}

// A peer that stays keeps its session keys, whatever happens to the others.
func TestH_LivePeers(t *testing.T) {
	for _, name := range []string{"wireguard", "awg"} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			protocol := hLiveProtocolOf(t, name)
			peer := protocol.user
			special := make(map[hLiveUser]hObject)
			protocol.user = func(u hLiveUser) hObject { return hWith(peer(u), special[u]) }
			server := hStartLiveServer(t, protocol, hAnna, hBen)
			echo := hEchoTCP(t)
			anna, ben := server.client(hAnna), server.client(hBen)
			annaConn, err := hDialTCP(anna, echo)
			require.NoError(t, err)
			benConn, err := hDialTCP(ben, echo)
			require.NoError(t, err)
			before := server.handshakes()[hPeerHex(hBen)]
			require.NotEmpty(t, before)
			benStays := func() {
				t.Helper()
				require.NoError(t, hExchange(benConn, 10_000), "ben was disconnected")
				require.Equal(t, before, server.handshakes()[hPeerHex(hBen)], "ben had to make a handshake")
			}

			// the address of one who goes is the new one's
			special[hCleo] = hObject{"allowed_ips": []string{hPeerAddress(hAnna) + "/32"}}
			require.Equal(t, []string{"in"}, server.update(hCleo, hBen).Users)
			server.gone(annaConn, echo, 1, "anna's connection goes on for cleo")
			require.NotContains(t, server.handshakes(), hPeerHex(hAnna))
			benStays()

			// another address of the same peer: the tunnel stays, what was open from the old address does not
			delete(special, hCleo)
			server.disconnect(hAnna)
			server.update(hAnna, hBen, hCleo)
			annaConn, err = hDialTCP(server.client(hAnna), echo)
			require.NoError(t, err, "anna is back")
			handshake := server.handshakes()[hPeerHex(hAnna)]
			special[hAnna] = hObject{"allowed_ips": []string{"10.9.0.77/32"}}
			require.Equal(t, []string{"in"}, server.update(hAnna, hBen, hCleo).Users)
			server.gone(annaConn, echo, 1, "anna's old address")
			require.Equal(t, handshake, server.handshakes()[hPeerHex(hAnna)])
			_, err = hDialTCP(server.running[hAnna.uuid], echo)
			require.Error(t, err, "she still sends from the old address")
			benStays()

			// another pre-shared key: the session of the old one ends
			delete(special, hAnna)
			server.update(hAnna, hBen, hCleo)
			annaConn, err = hDialTCP(server.running[hAnna.uuid], echo)
			require.NoError(t, err)
			presharedKey := "pre_shared_key"
			if name == "awg" {
				presharedKey = "preshared_key"
			}
			special[hAnna] = hObject{presharedKey: hPeerKey("another").String()}
			require.Equal(t, []string{"in"}, server.update(hAnna, hBen).Users)
			server.gone(annaConn, echo, 1, "anna's old key")
			benStays()

			// what is only the keepalive cuts nothing
			special[hBen] = hObject{"persistent_keepalive_interval": 25}
			require.Equal(t, []string{"in"}, server.update(hAnna, hBen).Users)
			require.NoError(t, hExchange(benConn, 10_000))

			// a list with a peer twice is refused before anything changes
			options := hParseOptions(t, server.ctx, server.config(hBen, hCleo, hCleo))
			require.Error(t, server.box.HotReload(context.Background(), &options))
			require.NoError(t, hExchange(benConn, 10_000))
			_, err = hDialTCP(server.client(hCleo), echo)
			require.Error(t, err)

			// what the running device cannot do replaces it
			special[hCleo] = hObject{"address": "127.0.0.3", "port": 1}
			result := server.update(hBen, hCleo)
			require.Empty(t, result.Users)
			require.Equal(t, []string{"in"}, result.Outbounds.Replaced)
		})
	}
}

// With duplicate_cn a user has several sessions, and all of them end with the user.
func TestH_LiveUsersOpenVPNSessions(t *testing.T) {
	protocol := hLiveProtocolOf(t, "openvpn udp")
	inbounds := protocol.inbounds
	protocol.inbounds = func(port int) []hObject {
		server := inbounds(port)
		server[0]["duplicate_cn"] = true
		return server
	}
	server := hStartLiveServer(t, protocol, hAnna, hBen)
	echo := hEchoTCP(t)
	var annas []adapter.Outbound
	var conns []net.Conn
	for range 3 {
		client, outbound, err := protocol.startClient(server.clientConfig(hAnna))
		require.NoError(t, err)
		t.Cleanup(func() { client.Close() })
		conn, err := hDialTCP(outbound, echo)
		require.NoError(t, err)
		annas, conns = append(annas, outbound), append(conns, conn)
	}
	benConn, err := hDialTCP(server.client(hBen), echo)
	require.NoError(t, err)

	require.Equal(t, []string{"in"}, server.update(hBen).Users)
	for _, conn := range conns {
		server.gone(conn, echo, 1, "a session of anna goes on")
	}
	for _, anna := range annas { // told to connect again, she is refused, and says so
		require.Eventually(t, func() bool {
			return adapter.StatusError(anna.(*hTunnel).Outbound) != nil
		}, 20*time.Second, 50*time.Millisecond)
	}
	require.NoError(t, hExchange(benConn, 10_000), "ben was disconnected")
}

// An address of one's own moves its user, or whoever has it, and nobody else.
func TestH_LiveUsersOpenVPNAddress(t *testing.T) {
	protocol := hLiveProtocolOf(t, "openvpn udp")
	login := protocol.user
	addresses := make(map[hLiveUser]string)
	protocol.user = func(u hLiveUser) hObject {
		user := login(u)
		if address := addresses[u]; address != "" {
			user["address"] = []string{address + "/32"}
		}
		return user
	}
	outbound := protocol.outbound
	protocol.outbound = func(port int, u hLiveUser) []hObject {
		client := outbound(port, u)
		delete(client[0], "address")
		return client
	}
	server := hStartLiveServer(t, protocol, hAnna, hBen)
	echo := hEchoTCP(t)
	anna := server.client(hAnna)
	annaConn, err := hDialTCP(anna, echo) // the first one gets 10.9.0.2
	require.NoError(t, err)
	benConn, err := hDialTCP(server.client(hBen), echo)
	require.NoError(t, err)

	addresses[hCleo] = "10.9.0.2"
	require.Equal(t, []string{"in"}, server.update(hAnna, hBen, hCleo).Users)
	server.gone(annaConn, echo, 1, "anna's address is cleo's")
	cleoConn, err := hDialTCP(server.client(hCleo), echo)
	require.NoError(t, err, "cleo")
	require.Eventually(t, func() bool {
		conn, err := hDialTCP(anna, echo)
		if err == nil {
			conn.Close()
		}
		return err == nil
	}, 20*time.Second, 100*time.Millisecond, "anna's client gets another address by itself")

	addresses[hCleo] = "10.9.0.200"
	server.update(hAnna, hBen, hCleo)
	server.gone(cleoConn, echo, 1, "cleo's old address")
	require.NoError(t, hExchange(benConn, 10_000), "ben was disconnected")

	addresses[hCleo] = "10.10.0.1"
	options := hParseOptions(t, server.ctx, server.config(hAnna, hBen, hCleo))
	require.ErrorContains(t, server.box.HotReload(context.Background(), &options), "outside")
	require.NoError(t, hExchange(benConn, 10_000), "ben was disconnected")
}

// Each request of a connection that stays open is checked with the users of now.
func TestH_LiveUsersHTTPKeepAlive(t *testing.T) {
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hello") }))
	defer web.Close()
	for _, typ := range []string{"http", "mixed"} {
		t.Run(typ, func(t *testing.T) {
			protocol := hLiveProtocolOf(t, "mixed socks")
			protocol.inbounds = func(port int) []hObject {
				return []hObject{{"type": typ, "tag": "in", "listen": "127.0.0.1", "listen_port": port}}
			}
			server := hStartLiveServer(t, protocol, hAnna, hBen)
			conn, err := net.Dial("tcp", fmt.Sprint("127.0.0.1:", server.port))
			require.NoError(t, err)
			defer conn.Close()
			reader := std_bufio.NewReader(conn)
			get := func(u hLiveUser) int {
				t.Helper()
				login := base64.StdEncoding.EncodeToString([]byte(u.name + ":" + u.uuid))
				_, err := fmt.Fprintf(conn, "GET %s/ HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: Basic %s\r\n\r\n", web.URL, web.Listener.Addr(), login)
				require.NoError(t, err)
				conn.SetReadDeadline(time.Now().Add(5 * time.Second))
				response, err := http.ReadResponse(reader, nil)
				require.NoError(t, err)
				_, err = io.Copy(io.Discard, response.Body)
				require.NoError(t, err)
				return response.StatusCode
			}
			require.Equal(t, 200, get(hAnna))
			require.Equal(t, 200, get(hAnna))
			server.update(hBen, hCleo)
			require.Equal(t, 407, get(hAnna))
			require.Equal(t, 200, get(hCleo))
			require.Equal(t, 200, get(hBen))
		})
	}
}

// Without users the door is open, and a name with two passwords says nothing about the connection.
func TestH_LiveLoginsThatReplace(t *testing.T) {
	server := hStartLiveServer(t, hLiveProtocolOf(t, "socks"), hAnna)
	other := hLiveUser{hAnna.name, hBen.uuid}
	require.Equal(t, []string{"in"}, server.update(hAnna, other).Inbounds.Replaced)
	require.Equal(t, []string{"in"}, server.update(hAnna).Inbounds.Replaced)
	require.Equal(t, []string{"in"}, server.update(hAnna, hBen).Users)
	require.Equal(t, []string{"in"}, server.update().Inbounds.Replaced)
	require.Equal(t, []string{"in"}, server.update(hBen).Inbounds.Replaced)
	conn, err := hDialTCP(server.client(hBen), hEchoTCP(t))
	require.NoError(t, err)
	conn.Close()
}

// The peers of a client are its way out: another one is another tunnel.
func TestH_LivePeersOfAClient(t *testing.T) {
	server := hStartLiveServer(t, hLiveProtocolOf(t, "wireguard"), hAnna)
	client, _, err := server.protocol.startClient(server.clientConfig(hAnna))
	require.NoError(t, err)
	defer client.Close()
	config := strings.Replace(server.clientConfig(hAnna), `"127.0.0.1"`, `"127.0.0.2"`, 1)
	options := hParseOptions(t, server.ctx, config)
	result, err := client.HotReloadWithResult(context.Background(), &options)
	require.NoError(t, err)
	require.Empty(t, result.Users)
	require.Equal(t, []string{"out"}, result.Outbounds.Replaced)
}

// An endpoint and an inbound may have the same tag, as those without one do: the inbound was removed and not made again
// when the endpoint took new peers in the same reload.
func TestH_LivePeersBesideAnInboundOfTheSameTag(t *testing.T) {
	server := hStartLiveServer(t, hLiveProtocolOf(t, "wireguard"), hAnna)
	reload := func(port int, users ...hLiveUser) box.HotReloadResult {
		options := hParseOptions(t, server.ctx, server.config(users...))
		inbound := hParseOptions(t, server.ctx, fmt.Sprintf(`{"inbounds":[{"type":"mixed","tag":"in","listen":"127.0.0.1","listen_port":%d}]}`, port))
		options.Inbounds = inbound.Inbounds
		result, err := server.box.HotReloadWithResult(context.Background(), &options)
		require.NoError(t, err)
		return result
	}
	reload(hFreeTCPPort(t), hAnna)
	port := hFreeTCPPort(t)
	result := reload(port, hAnna, hBen)
	require.Equal(t, []string{"in"}, result.Users)
	require.Equal(t, []string{"in"}, result.Inbounds.Replaced)
	conn, err := net.Dial("tcp", fmt.Sprint("127.0.0.1:", port))
	require.NoError(t, err, "the inbound is gone")
	conn.Close()
}

// An address of two peers is of the later one. The other one has it once that one is gone.
func TestH_LivePeersThatShareAnAddress(t *testing.T) {
	for _, name := range []string{"wireguard", "awg"} {
		t.Run(name, func(t *testing.T) {
			protocol := hLiveProtocolOf(t, name)
			peer := protocol.user
			protocol.user = func(u hLiveUser) hObject {
				return hWith(peer(u), hObject{"allowed_ips": []string{hPeerAddress(hAnna) + "/32"}})
			}
			server := hStartLiveServer(t, protocol, hAnna, hBen)
			server.update(hAnna)
			_, err := hDialTCP(server.client(hAnna), hEchoTCP(t))
			require.NoError(t, err)
		})
	}
}

// One inbound took its new users and the next one refuses its list: neither config runs then, and going back to the old
// one said that nothing had changed, while the first inbound went on with the new users.
func TestH_HotReloadAfterOneThatFailedHalfway(t *testing.T) {
	ctx := include.Context(context.Background())
	ports := []int{hFreeTCPPort(t), hFreeTCPPort(t)}
	config := func(first, second string) string {
		return fmt.Sprintf(`{"log":{"disabled":true},"inbounds":[
			{"type":"trojan","tag":"a","listen":"127.0.0.1","listen_port":%d,"users":[%s]},
			{"type":"trojan","tag":"b","listen":"127.0.0.1","listen_port":%d,"users":[%s]}]}`, ports[0], first, ports[1], second)
	}
	const anna, ben, twice = `{"name":"anna","password":"1"}`, `{"name":"ben","password":"2"}`, `{"name":"x","password":"3"},{"name":"y","password":"3"}`
	reload := func(instance *box.Box, config string) error {
		options := hParseOptions(t, ctx, config)
		return instance.HotReload(context.Background(), &options)
	}
	instance := hStartLiveBox(t, ctx, config(anna, anna))
	require.Error(t, reload(instance, config(twice, ben)), "the first one refuses: nothing is changed")
	require.NoError(t, reload(instance, config(ben, anna)))
	require.Error(t, reload(instance, config(anna, twice)))
	require.ErrorContains(t, reload(instance, config(ben, anna)), "restart")
}
