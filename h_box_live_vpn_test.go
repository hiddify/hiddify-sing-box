//go:build with_openvpn && with_ikev2 && with_sstp && with_masque && with_quic && with_utls

package box_test

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/include"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func init() {
	hLiveVPNs = hLiveVPNProtocols
}

// hLiveVPNProtocols are the VPN servers whose users sign in with a name and a password, over each transport.
func hLiveVPNProtocols(t *testing.T) []hLiveProtocol {
	certificate, key := hSelfSigned(t)
	server := func(typ string, port int, more ...hObject) []hObject {
		return []hObject{hWith(hObject{
			"type": typ, "tag": "in", "listen": "127.0.0.1", "listen_port": port, "address": []string{"10.9.0.1/24"},
		}, more...)}
	}
	login := func(u hLiveUser) hObject { return hObject{"username": u.name, "password": u.uuid} }
	client := func(typ string, port int, u hLiveUser, more ...hObject) []hObject {
		return []hObject{hWith(hWith(login(u), hObject{"type": typ, "tag": "out", "server": "127.0.0.1", "server_port": port}), more...)}
	}
	serverTLS := hObject{"tls": hObject{"enabled": true, "certificate": []string{certificate}, "key": []string{key}}}
	clientTLS := hObject{"tls": hObject{"enabled": true, "insecure": true, "server_name": "localhost"}}
	vpn := func(name string, inbounds func(port int) []hObject, outbound func(port int, u hLiveUser) []hObject) hLiveProtocol {
		return hLiveProtocol{
			name: name, inbounds: inbounds, outbound: outbound, user: login,
			udp: true, tunnel: netip.MustParseAddr("10.9.0.1"), holdsRefused: true,
		}
	}
	ikev2 := func(name string, onServer func(port int) hObject, onClient func(port int) hObject) hLiveProtocol {
		return vpn(name, func(port int) []hObject {
			return server("ikev2-server", port, hObject{
				"nat_traversal_port": port, "certificate": []string{certificate}, "key": []string{key}, "udp_timeout": "4s",
			}, onServer(port))
		}, func(port int, u hLiveUser) []hObject {
			return client("ikev2-client", port, u, hObject{
				"certificate": []string{certificate}, "remote_id": "server", "udp_timeout": "4s",
			}, onClient(port))
		})
	}
	masque := func(version int) hLiveProtocol {
		return vpn(fmt.Sprint("masque http", version), func(port int) []hObject {
			return server("masque-server", port, serverTLS, hObject{"udp_timeout": "4s"})
		}, func(port int, u hLiveUser) []hObject {
			return client("masque-client", port, u, clientTLS, hObject{"version": version, "disable_version_fallback": true})
		})
	}
	return []hLiveProtocol{
		vpn("sstp", func(port int) []hObject {
			return server("sstp-server", port, serverTLS, hObject{"udp_timeout": "4s"})
		}, func(port int, u hLiveUser) []hObject {
			return client("sstp-client", port, u, clientTLS)
		}),
		ikev2("ikev2 udp", func(int) hObject { return nil }, func(port int) hObject {
			return hObject{"nat_traversal_port": port}
		}),
		ikev2("ikev2 tcp", func(port int) hObject {
			return hObject{"tcp_encapsulation": true, "tcp_port": port}
		}, func(port int) hObject {
			return hObject{"transport": "tcp"}
		}),
		masque(3),
		masque(2),
		masque(1),
	}
}

// hVPNOf is the protocol with this name, without the ones that need no VPN to be made.
func hVPNOf(t *testing.T, name string) hLiveProtocol {
	for _, protocol := range hLiveVPNProtocols(t) {
		if protocol.name == name {
			return protocol
		}
	}
	require.Fail(t, "no protocol "+name)
	return hLiveProtocol{}
}

// hWithServer is the protocol with more options of the server.
func hWithServer(protocol hLiveProtocol, more hObject) hLiveProtocol {
	inbounds := protocol.inbounds
	protocol.inbounds = func(port int) []hObject { return []hObject{hWith(inbounds(port)[0], more)} }
	return protocol
}

func hTunnelAddress(t *testing.T, client adapter.Outbound) string {
	t.Helper()
	inet4Address, _ := client.(*hTunnel).Outbound.(interface {
		PortAddresses() (netip.Addr, netip.Addr)
	}).PortAddresses()
	return inet4Address.String()
}

// hDownload is a download that goes on until it is cut, and knows its longest pause.
type hDownload struct {
	access  sync.Mutex
	bytes   int64
	last    time.Time
	longest time.Duration
}

func hStartDownload(t *testing.T, client adapter.Outbound) *hDownload {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		block := make([]byte, 16<<10)
		for {
			if _, err := conn.Write(block); err != nil {
				return
			}
			time.Sleep(time.Millisecond) // 16 MB/s: several of them, and the race detector, share this machine
		}
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNet(listener.Addr()))
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	download := &hDownload{last: time.Now()}
	go func() {
		buffer := make([]byte, 64<<10)
		for {
			n, err := conn.Read(buffer)
			if err != nil {
				return
			}
			now := time.Now()
			download.access.Lock()
			download.bytes += int64(n)
			download.longest = max(download.longest, now.Sub(download.last))
			download.last = now
			download.access.Unlock()
		}
	}()
	require.Eventually(t, func() bool { return download.size() > 1<<20 }, 10*time.Second, 10*time.Millisecond, "no download")
	return download
}

func (d *hDownload) size() int64 {
	d.access.Lock()
	defer d.access.Unlock()
	return d.bytes
}

// pause is the longest one, with the one that lasts now.
func (d *hDownload) pause() time.Duration {
	d.access.Lock()
	defer d.access.Unlock()
	return max(d.longest, time.Since(d.last))
}

func (d *hDownload) goesOn(t *testing.T, message string) {
	t.Helper()
	before := d.size()
	require.Eventually(t, func() bool { return d.size() > before+1<<20 }, 10*time.Second, 10*time.Millisecond, message)
	require.Less(t, d.pause(), 3*time.Second, message) // a new tunnel would be another connection anyway
}

// Anna is cut in the middle of a download, and Ben's goes on, in the tunnel and with the address he has. The same list
// again changes nothing.
func TestH_LiveVPNUsersInADownload(t *testing.T) {
	for _, protocol := range hLiveVPNProtocols(t) {
		t.Run(protocol.name, func(t *testing.T) {
			server := hStartLiveServer(t, protocol, hAnna, hBen)
			anna, ben := server.client(hAnna), server.client(hBen)
			annaDownload, benDownload := hStartDownload(t, anna), hStartDownload(t, ben)
			address := hTunnelAddress(t, ben)

			result := server.update(hAnna, hBen)
			require.True(t, result.IsEmpty(), "%+v", result)
			annaDownload.goesOn(t, "anna, with the same list")

			require.Equal(t, []string{"in"}, server.update(hBen, hCleo).Users)
			require.Eventually(t, func() bool {
				before := annaDownload.size()
				time.Sleep(300 * time.Millisecond)
				return annaDownload.size() == before
			}, 3*time.Second, time.Millisecond, "anna's download goes on")
			benDownload.goesOn(t, "ben's download was cut")
			hStartDownload(t, server.client(hCleo))
			for range 5 {
				server.update(hBen)
				server.update(hBen, hCleo, hAnna)
			}
			benDownload.goesOn(t, "ben's download was cut")
			require.Equal(t, address, hTunnelAddress(t, ben))
		})
	}
}

// The only address of the pool is free again when its user is gone, and not before.
func TestH_LiveVPNUsersFreeTheAddress(t *testing.T) {
	for _, protocol := range hLiveVPNProtocols(t) {
		t.Run(protocol.name, func(t *testing.T) {
			t.Parallel()
			server := hStartLiveServer(t, hWithServer(protocol, hObject{"address": []string{"10.9.0.1/30"}}), hAnna, hBen)
			echo := hEchoTCP(t)
			_, err := hDialTCP(server.client(hAnna), echo)
			require.NoError(t, err)
			ben := server.client(hBen)
			_, err = hDialTCP(ben, echo)
			require.Error(t, err, "there is one address only")
			ben.(*hTunnel).client.Close()

			require.Equal(t, []string{"in"}, server.update(hBen, hCleo).Users)
			cleo := server.client(hCleo)
			_, err = hDialTCP(cleo, echo)
			require.NoError(t, err, "anna's address is not free")
			require.Equal(t, "10.9.0.2", hTunnelAddress(t, cleo))
		})
	}
}

// Who is removed while she signs in has no tunnel afterwards, at whatever step of it that was: she has many clients, and is
// removed when the first of them is in.
func TestH_LiveVPNUsersGoneWhileTheySignIn(t *testing.T) {
	for _, protocol := range hLiveVPNProtocols(t) {
		t.Run(protocol.name, func(t *testing.T) {
			server := hStartLiveServer(t, protocol, hAnna, hBen)
			endpoint, _ := server.box.Outbound().Outbound("in")
			tunnels := func() (open int) {
				for host := 2; host < 255; host++ {
					if endpoint.(adapter.OutboundWithPreferredRoutes).PreferredAddress(nil, netip.AddrFrom4([4]byte{10, 9, 0, byte(host)})) {
						open++
					}
				}
				return open
			}
			clientConfig := server.clientConfig(hAnna)
			without := hParseOptions(t, server.ctx, server.config(hBen))
			with := hParseOptions(t, server.ctx, server.config(hAnna, hBen))
			for range 8 {
				var clients []*box.Box
				for range 12 {
					ctx := include.Context(context.Background())
					client, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, clientConfig)})
					require.NoError(t, err)
					defer client.Close()
					clients = append(clients, client)
				}
				var starts sync.WaitGroup
				for _, client := range clients {
					starts.Go(func() { client.Start() })
				}
				require.Eventually(t, func() bool { return tunnels() > 0 }, 10*time.Second, 50*time.Microsecond)
				require.NoError(t, server.box.HotReload(context.Background(), &without))
				starts.Wait()
				time.Sleep(300 * time.Millisecond)
				require.Zero(t, tunnels(), "she still has tunnels")
				for _, client := range clients {
					client.Close()
				}
				require.NoError(t, server.box.HotReload(context.Background(), &with))
			}
		})
	}
}

// An address of one's own moves its user, or whoever has it, and nobody else.
func TestH_LiveVPNUsersWithAnAddress(t *testing.T) {
	for _, protocol := range hLiveVPNProtocols(t) {
		t.Run(protocol.name, func(t *testing.T) {
			t.Parallel()
			login := protocol.user
			addresses := make(map[hLiveUser]string)
			protocol.user = func(u hLiveUser) hObject {
				user := login(u)
				if address := addresses[u]; address != "" {
					user["address"] = []string{address + "/32"}
				}
				return user
			}
			server := hStartLiveServer(t, protocol, hAnna, hBen)
			echo := hEchoTCP(t)
			anna := server.client(hAnna)
			annaConn, err := hDialTCP(anna, echo)
			require.NoError(t, err)
			require.Equal(t, "10.9.0.2", hTunnelAddress(t, anna))
			ben := server.client(hBen)
			benConn, err := hDialTCP(ben, echo)
			require.NoError(t, err)
			benAddress := hTunnelAddress(t, ben)

			addresses[hCleo] = "10.9.0.2"
			require.Equal(t, []string{"in"}, server.update(hAnna, hBen, hCleo).Users)
			server.gone(annaConn, echo, 1, "anna's address is cleo's")
			cleo := server.client(hCleo)
			require.Eventually(t, func() bool { // her client may have come before her address was free
				conn, err := hDialTCP(cleo, echo)
				if err == nil {
					conn.Close()
				}
				return err == nil
			}, 20*time.Second, 100*time.Millisecond, "cleo")
			require.Equal(t, "10.9.0.2", hTunnelAddress(t, cleo))
			require.Eventually(t, func() bool {
				conn, err := hDialTCP(anna, echo)
				if err == nil {
					conn.Close()
				}
				return err == nil
			}, 20*time.Second, 100*time.Millisecond, "anna's client gets another address by itself")
			require.NotEqual(t, "10.9.0.2", hTunnelAddress(t, anna))
			require.NoError(t, hExchange(benConn, 10_000), "ben was disconnected")
			require.Equal(t, benAddress, hTunnelAddress(t, ben))

			addresses[hCleo] = "10.10.0.1"
			options := hParseOptions(t, server.ctx, server.config(hAnna, hBen, hCleo))
			require.ErrorContains(t, server.box.HotReload(context.Background(), &options), "outside")
			require.NoError(t, hExchange(benConn, 10_000), "ben was disconnected")
		})
	}
}

// The keys of a tunnel are renewed while users come and go. Without new ones it would end after the lifetime.
func TestH_LiveUsersIKEv2NewKeys(t *testing.T) {
	protocol := hWithServer(hVPNOf(t, "ikev2 udp"), hObject{"ike_lifetime": "4s", "child_lifetime": "3s"})
	server := hStartLiveServer(t, protocol, hAnna, hBen)
	_, err := hDialTCP(server.client(hAnna), hEchoTCP(t))
	require.NoError(t, err)
	ben := server.client(hBen)
	download := hStartDownload(t, ben)
	address := hTunnelAddress(t, ben) // the second one: after another login he would have the first, which gets free
	for end := time.Now().Add(13 * time.Second); time.Now().Before(end); {
		server.update(hBen, hCleo)
		time.Sleep(200 * time.Millisecond)
		server.update(hAnna, hBen)
		time.Sleep(200 * time.Millisecond)
	}
	download.goesOn(t, "ben's download was cut")
	require.Equal(t, "10.9.0.3", address)
	require.Equal(t, address, hTunnelAddress(t, ben))
}

// Who came with the pre-shared key is none of the users, and stays when they change.
func TestH_LiveUsersIKEv2BesideAPresharedKey(t *testing.T) {
	protocol := hWithServer(hVPNOf(t, "ikev2 udp"), hObject{"pre_shared_key": "secret"})
	office, login := hLiveUser{uuid: "office"}, protocol.outbound
	protocol.outbound = func(port int, u hLiveUser) []hObject {
		client := login(port, u)
		if u == office {
			for _, key := range []string{"username", "password", "certificate"} {
				delete(client[0], key)
			}
			client[0]["pre_shared_key"] = "secret"
		}
		return client
	}
	server := hStartLiveServer(t, protocol, hAnna)
	echo := hEchoTCP(t)
	officeConn, err := hDialTCP(server.client(office), echo)
	require.NoError(t, err)
	annaConn, err := hDialTCP(server.client(hAnna), echo)
	require.NoError(t, err)
	require.Equal(t, []string{"in"}, server.update(hBen).Users)
	server.gone(annaConn, echo, 1, "anna's connection goes on")
	require.NoError(t, hExchange(officeConn, 10_000), "the office was disconnected")
}

// A MASQUE user with a key, and no password, comes and goes like the others, and so does one whose routes change.
func TestH_LiveUsersMASQUEKeys(t *testing.T) {
	serverPrivate, serverPublic := hDeviceKey(t)
	privates, publics := make(map[hLiveUser]string), make(map[hLiveUser]string)
	for _, user := range []hLiveUser{hAnna, hBen, hCleo} {
		privates[user], publics[user] = hDeviceKey(t)
	}
	routes := make(map[hLiveUser]string)
	protocol := hVPNOf(t, "masque http3")
	protocol.inbounds = func(port int) []hObject {
		return []hObject{{
			"type": "masque-server", "tag": "in", "listen": "127.0.0.1", "listen_port": port, "address": []string{"10.9.0.1/24"},
			"private_key": serverPrivate, "udp_timeout": "4s",
		}}
	}
	address := func(u hLiveUser) string {
		return "10.9.0." + map[hLiveUser]string{hAnna: "2", hBen: "3", hCleo: "4"}[u]
	}
	protocol.user = func(u hLiveUser) hObject {
		user := hObject{"username": u.name, "public_key": publics[u], "address": []string{address(u) + "/32"}}
		if route := routes[u]; route != "" {
			user["allowed_routes"] = []string{route}
		}
		return user
	}
	protocol.tunnel = netip.Addr{} // the client is an outbound
	server := &hLiveServer{T: t, protocol: protocol, port: hFreePort(t), apiPort: hFreeTCPPort(t), running: make(map[string]adapter.Outbound), ctx: include.Context(context.Background())}
	config := func(users ...hLiveUser) string {
		server.protocol.tunnel = netip.MustParseAddr("10.9.0.1")
		defer func() { server.protocol.tunnel = netip.Addr{} }()
		return server.config(users...)
	}
	server.box = hStartLiveBox(t, server.ctx, config(hAnna, hBen))
	reload := func(users ...hLiveUser) box.HotReloadResult {
		options := hParseOptions(t, server.ctx, config(users...))
		result, err := server.box.HotReloadWithResult(context.Background(), &options)
		require.NoError(t, err)
		return result
	}
	echo := hEchoTCP(t)
	dial := func(u hLiveUser) (net.Conn, error) {
		endpoint := fmt.Sprint("127.0.0.1:", server.port)
		client := hStartLiveBox(t, include.Context(context.Background()), fmt.Sprintf(`{"log": {"disabled": true}, "outbounds": [{"type": "masque", "tag": "out", "vhttp": "h3",
			"device": {"private_key": %q, "endpoint_public_key": %q, "ipv4": %q, "endpoint_v4": %q, "endpoint_h2_v4": %q}}],
			"experimental": {"monitoring": {"urls": ["http://10.9.0.1:1/"], "ipinfo_url": "http://10.9.0.1:1/"}}}`,
			privates[u], serverPublic, address(u), endpoint, endpoint))
		outbound, _ := client.Outbound().Outbound("out")
		conn, err := hDialTCP(&hTunnel{Outbound: outbound, client: client, server: netip.MustParseAddr("10.9.0.1")}, echo)
		if err != nil {
			client.Close() // it would go on trying, and take the address from the next client with the same key
		}
		return conn, err
	}
	annaConn, err := dial(hAnna)
	require.NoError(t, err)
	benConn, err := dial(hBen)
	require.NoError(t, err)
	_, err = dial(hCleo)
	require.Error(t, err, "cleo is not there yet")

	require.Equal(t, []string{"in"}, reload(hBen, hCleo).Users)
	server.gone(annaConn, echo, 1, "anna's connection goes on")
	_, err = dial(hAnna)
	require.Error(t, err, "anna still gets in")
	cleoConn, err := dial(hCleo)
	require.NoError(t, err, "cleo")
	require.NoError(t, hExchange(benConn, 10_000), "ben was disconnected")

	routes[hCleo] = "192.168.7.0/24"
	require.Equal(t, []string{"in"}, reload(hBen, hCleo).Users)
	server.gone(cleoConn, echo, 1, "cleo has other routes")
	require.NoError(t, hExchange(benConn, 10_000), "ben was disconnected")
}

// A server that starts without a key does not ask its clients for a certificate, and one without users lets everybody in.
func TestH_LiveVPNUsersThatReplace(t *testing.T) {
	_, public := hDeviceKey(t)
	protocol := hVPNOf(t, "masque http2")
	login := protocol.user
	protocol.user = func(u hLiveUser) hObject {
		if u == hCleo {
			return hObject{"username": u.name, "public_key": public}
		}
		return login(u)
	}
	server := hStartLiveServer(t, protocol, hAnna)
	require.Equal(t, []string{"in"}, server.update(hAnna, hBen).Users)
	require.Equal(t, []string{"in"}, server.update(hAnna, hCleo).Outbounds.Replaced)
	require.Equal(t, []string{"in"}, server.update(hAnna).Users)
	require.Equal(t, []string{"in"}, server.update(hAnna, hCleo).Users)
	require.Equal(t, []string{"in"}, server.update().Outbounds.Replaced)
	require.Equal(t, []string{"in"}, server.update(hBen).Outbounds.Replaced)
	_, err := hDialTCP(server.client(hBen), hEchoTCP(t))
	require.NoError(t, err)
}
