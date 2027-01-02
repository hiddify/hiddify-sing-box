//go:build with_openvpn

package box_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	boxInbound "github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/experimental/v2rayapi"
	"github.com/sagernet/sing-box/hiddify/peeruser"
	"github.com/sagernet/sing-box/hiddify/vpnuser"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	sJSON "github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
	"golang.org/x/net/http2"
	"golang.org/x/sync/errgroup"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

type hLiveUser struct{ name, uuid string }

var (
	hAnna = hLiveUser{"anna", "11111111-1111-4111-8111-111111111111"}
	hBen  = hLiveUser{"ben", "22222222-2222-4222-8222-222222222222"}
	hCleo = hLiveUser{"cleo", "33333333-3333-4333-8333-333333333333"}
)

func (u hLiveUser) key() string {
	return base64.StdEncoding.EncodeToString([]byte(strings.ReplaceAll(u.uuid, "-", "")))
}

type hObject = map[string]any

// hLiveProtocol is a protocol with users: the inbound without them, one user in the list, and the
// outbound of a user.
type hLiveProtocol struct {
	name     string
	inbounds func(port int) []hObject // the users go into the last one
	user     func(u hLiveUser) hObject
	outbound func(port int, u hLiveUser) []hObject // the first one is dialed
	udp      bool
	// tunnel says that the server is an endpoint and the clients are its peers, with this address of its
	// own; the outbound above is an endpoint then, too
	tunnel netip.Addr
	field  string // that holds its users, "users" if empty
	// the server keeps a refused connection open for up to a minute to give nothing away, and the client
	// goes on using it: mieru does so on purpose
	holdsRefused bool
}

// namesLogin says that the client signs in with the name.
func (p hLiveProtocol) namesLogin() bool {
	kind, _, _ := strings.Cut(p.name, " ")
	return slices.Contains([]string{"mieru", "ssh", "socks", "http", "mixed", "openvpn", "sstp", "ikev2", "masque"}, kind)
}

func hWith(base hObject, more ...hObject) hObject {
	merged := hObject{}
	for _, object := range append([]hObject{base}, more...) {
		for key, value := range object {
			merged[key] = value
		}
	}
	return merged
}

const hServerKey = "MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE="

// hLiveVPNs are more protocols, in a build that has them.
var hLiveVPNs = func(*testing.T) []hLiveProtocol { return nil }

func hLiveProtocols(t *testing.T) []hLiveProtocol {
	certificate, key := hSelfSignedPEM(t)
	serverTLS := hObject{"tls": hObject{"enabled": true, "certificate": []string{certificate}, "key": []string{key}}}
	serverQUIC := hObject{"tls": hObject{"enabled": true, "alpn": []string{"h3"}, "certificate": []string{certificate}, "key": []string{key}}}
	clientTLS := hObject{"tls": hObject{"enabled": true, "insecure": true, "server_name": "localhost"}}
	clientQUIC := hObject{"tls": hObject{"enabled": true, "insecure": true, "server_name": "localhost", "alpn": []string{"h3"}}}
	at := func(typ string, port int, more ...hObject) []hObject {
		return []hObject{hWith(hObject{"type": typ, "tag": "in", "listen": "127.0.0.1", "listen_port": port}, more...)}
	}
	to := func(typ string, port int, more ...hObject) []hObject {
		return []hObject{hWith(hObject{"type": typ, "tag": "out", "server": "127.0.0.1", "server_port": port}, more...)}
	}
	uuidUser := func(u hLiveUser) hObject { return hObject{"name": u.name, "uuid": u.uuid} }
	passwordUser := func(u hLiveUser) hObject { return hObject{"name": u.name, "password": u.uuid} }
	v2ray := func(name, typ string, user func(hLiveUser) hObject, both hObject, server hObject) hLiveProtocol {
		return hLiveProtocol{
			name:     name,
			inbounds: func(port int) []hObject { return at(typ, port, serverTLS, both, server) },
			user:     user,
			outbound: func(port int, u hLiveUser) []hObject {
				credential := user(u)
				delete(credential, "name")
				return to(typ, port, clientTLS, both, credential)
			},
			udp: true,
		}
	}
	quic := func(typ string, user func(hLiveUser) hObject, both hObject) hLiveProtocol {
		return hLiveProtocol{
			name:     typ,
			inbounds: func(port int) []hObject { return at(typ, port, serverQUIC, both) },
			user:     user,
			outbound: func(port int, u hLiveUser) []hObject {
				credential := user(u)
				delete(credential, "name")
				return to(typ, port, clientQUIC, both, credential)
			},
			udp: true,
		}
	}
	multiplex := hObject{"multiplex": hObject{"enabled": true}}
	speed := hObject{"up_mbps": 100, "down_mbps": 100}
	snell := func(server, client int) hLiveProtocol {
		return hLiveProtocol{
			name:     fmt.Sprint("snell", server),
			inbounds: func(port int) []hObject { return at("snell", port, hObject{"version": server, "psk": hServerKey}) },
			user:     func(u hLiveUser) hObject { return hObject{"name": u.name, "userkey": u.uuid} },
			outbound: func(port int, u hLiveUser) []hObject {
				return to("snell", port, hObject{"version": client, "psk": hServerKey, "userkey": u.uuid})
			},
		}
	}
	mieru := func(network string) hLiveProtocol {
		ports := func(port int) hObject {
			return hObject{"portBindings": []hObject{{"protocol": network, "port": port}}}
		}
		return hLiveProtocol{
			name:         "mieru " + network,
			holdsRefused: true,
			inbounds: func(port int) []hObject {
				return []hObject{hWith(hObject{"type": "mieru", "tag": "in", "listen": "127.0.0.1"}, ports(port))}
			},
			user: func(u hLiveUser) hObject { return hObject{"username": u.name, "password": u.uuid} },
			outbound: func(port int, u hLiveUser) []hObject {
				return []hObject{hWith(hObject{
					"type": "mieru", "tag": "out", "server": "127.0.0.1",
					"username": u.name, "password": u.uuid, "multiplexing": "MULTIPLEXING_HIGH",
				}, ports(port))}
			},
		}
	}
	method := hObject{"method": "2022-blake3-aes-256-gcm"}
	ssUser := func(u hLiveUser) hObject { return hObject{"name": u.name, "password": u.key()} }
	shadowsocks := func(name string, both hObject) hLiveProtocol {
		return hLiveProtocol{
			name: name,
			inbounds: func(port int) []hObject {
				return at("shadowsocks", port, method, hObject{"password": hServerKey}, both)
			},
			user: ssUser,
			outbound: func(port int, u hLiveUser) []hObject {
				return to("shadowsocks", port, method, hObject{"password": hServerKey + ":" + u.key()}, both)
			},
			udp: true,
		}
	}
	loginUser := func(u hLiveUser) hObject { return hObject{"username": u.name, "password": u.uuid} }
	httpProxy := func(name, typ string, version int) hLiveProtocol {
		protocol := hLiveProtocol{
			name:     name,
			inbounds: func(port int) []hObject { return at(typ, port, serverTLS) },
			user:     loginUser,
			outbound: func(port int, u hLiveUser) []hObject {
				return to("http", port, clientTLS, loginUser(u), hObject{"version": version, "disable_version_fallback": true})
			},
		}
		if version == 3 {
			protocol.inbounds = func(port int) []hObject { return at(typ, port, serverQUIC, hObject{"version": []int{3}}) }
		}
		return protocol
	}
	// a peer has the keys and the address its uuid gives
	wireguard := func(name string, both hObject) hLiveProtocol {
		typ, presharedKey := name, "pre_shared_key"
		if typ == "awg" {
			presharedKey = "preshared_key"
		}
		serverKey := hPeerKey("server")
		return hLiveProtocol{
			name: name,
			inbounds: func(port int) []hObject {
				server := hWith(hObject{
					"type": typ, "tag": "in", "address": []string{"10.9.0.1/16"}, "private_key": serverKey.String(), "listen_port": port,
				}, both)
				if typ == "wireguard" {
					server["udp_timeout"] = "4s"
				}
				return []hObject{server}
			},
			user: func(u hLiveUser) hObject {
				if u.uuid == "" {
					return hObject{"name": u.name, "public_key": "x", "allowed_ips": []string{"10.9.0.99/32"}}
				}
				return hObject{
					"name": u.name, "public_key": hPeerKey(u.uuid).PublicKey().String(), presharedKey: hPeerKey(u.uuid + "psk").String(),
					"allowed_ips": []string{hPeerAddress(u) + "/32"},
				}
			},
			outbound: func(port int, u hLiveUser) []hObject {
				return []hObject{hWith(hObject{
					"type": typ, "tag": "out", "address": []string{hPeerAddress(u) + "/32"}, "private_key": hPeerKey(u.uuid).String(),
					"mtu_discovery": false, "peers": []hObject{{
						"address": "127.0.0.1", "port": port, "public_key": serverKey.PublicKey().String(),
						presharedKey: hPeerKey(u.uuid + "psk").String(), "allowed_ips": []string{"0.0.0.0/0"},
					}},
				}, both)}
			},
			udp: true, tunnel: netip.MustParseAddr("10.9.0.1"), field: "peers", holdsRefused: true,
		}
	}
	authority, authorityKey := hSelfSigned(t)
	openvpn := func(network string) hLiveProtocol {
		return hLiveProtocol{
			name: "openvpn " + network,
			inbounds: func(port int) []hObject {
				return []hObject{{
					"type": "openvpn-server", "tag": "in", "listen": "127.0.0.1", "listen_port": port, "network": network,
					"address": []string{"10.9.0.1/24"}, "udp_timeout": "4s",
					"tls": hObject{
						"certificate": []string{authority}, "key": []string{authorityKey}, "client_certificate": []string{authority},
						"verify_client_certificate": "none",
					},
				}}
			},
			user: loginUser,
			outbound: func(port int, u hLiveUser) []hObject {
				return []hObject{hWith(hObject{
					"type": "openvpn-client", "tag": "out", "server": "127.0.0.1", "server_port": port, "network": network,
					"auth_refused_grace": "-1s", "explicit_exit_notify": 0, "tls": hObject{"certificate": []string{authority}},
				}, loginUser(u))}
			},
			udp: true, tunnel: netip.MustParseAddr("10.9.0.1"), holdsRefused: true,
		}
	}
	hostKey := hSSHKey(t)
	handshake := hTLSEchoServer(t, certificate, key)
	handshakeHost, handshakePort, _ := net.SplitHostPort(handshake)
	return append([]hLiveProtocol{
		v2ray("vless", "vless", uuidUser, nil, nil),
		v2ray("vless vision", "vless", func(u hLiveUser) hObject {
			return hObject{"name": u.name, "uuid": u.uuid, "flow": "xtls-rprx-vision"}
		}, nil, nil),
		v2ray("vless xhttp", "vless", uuidUser, hObject{"transport": hObject{"type": "xhttp", "path": "/a"}}, nil),
		v2ray("vless ws", "vless", uuidUser, hObject{"transport": hObject{"type": "ws", "path": "/a"}}, nil),
		v2ray("vless grpc", "vless", uuidUser, hObject{"transport": hObject{"type": "grpc", "service_name": "a"}}, nil),
		v2ray("vless multiplex", "vless", uuidUser, multiplex, nil),
		v2ray("vmess", "vmess", uuidUser, nil, nil),
		v2ray("vmess httpupgrade", "vmess", uuidUser, hObject{"transport": hObject{"type": "httpupgrade", "path": "/a"}}, nil),
		v2ray("trojan", "trojan", passwordUser, nil, nil),
		v2ray("trojan multiplex", "trojan", passwordUser, multiplex, nil),
		v2ray("anytls", "anytls", passwordUser, nil, nil),
		quic("hysteria", func(u hLiveUser) hObject { return hObject{"name": u.name, "auth_str": u.uuid} }, speed),
		quic("hysteria2", passwordUser, nil),
		quic("tuic", func(u hLiveUser) hObject { return hObject{"name": u.name, "uuid": u.uuid, "password": u.uuid} }, nil),
		shadowsocks("shadowsocks", nil),
		shadowsocks("shadowsocks multiplex", multiplex),
		{
			name: "shadowtls with shadowsocks",
			inbounds: func(port int) []hObject {
				return []hObject{
					{
						"type": "shadowtls", "tag": "outer", "listen": "127.0.0.1", "listen_port": port, "version": 3, "detour": "in",
						"users": []hObject{{"password": "x"}}, "handshake": hObject{"server": handshakeHost, "server_port": json.Number(handshakePort)},
					},
					hWith(hObject{"type": "shadowsocks", "tag": "in", "listen": "127.0.0.1", "password": hServerKey}, method),
				}
			},
			user: ssUser,
			outbound: func(port int, u hLiveUser) []hObject {
				return []hObject{
					hWith(hObject{"type": "shadowsocks", "tag": "out", "detour": "outer", "password": hServerKey + ":" + u.key()}, method),
					{
						"type": "shadowtls", "tag": "outer", "server": "127.0.0.1", "server_port": port, "version": 3, "password": "x",
						"tls": hObject{"enabled": true, "server_name": "localhost", "insecure": true},
					},
				}
			},
		},
		{
			name: "shadowtls",
			inbounds: func(port int) []hObject {
				return []hObject{
					hWith(hObject{"type": "shadowsocks", "tag": "inner", "listen": "127.0.0.1", "password": hServerKey}, method),
					{
						"type": "shadowtls", "tag": "in", "listen": "127.0.0.1", "listen_port": port, "version": 3, "detour": "inner",
						"handshake": hObject{"server": handshakeHost, "server_port": json.Number(handshakePort)},
					},
				}
			},
			user: passwordUser,
			outbound: func(port int, u hLiveUser) []hObject {
				return []hObject{
					hWith(hObject{"type": "shadowsocks", "tag": "out", "detour": "outer", "password": hServerKey}, method),
					{
						"type": "shadowtls", "tag": "outer", "server": "127.0.0.1", "server_port": port, "version": 3, "password": u.uuid,
						"tls": hObject{"enabled": true, "server_name": "localhost", "insecure": true},
					},
				}
			},
		},
		snell(5, 4),
		snell(6, 6),
		mieru("TCP"),
		mieru("UDP"),
		{
			name:     "socks",
			inbounds: func(port int) []hObject { return at("socks", port) },
			user:     loginUser,
			outbound: func(port int, u hLiveUser) []hObject { return to("socks", port, loginUser(u)) },
			udp:      true,
		},
		httpProxy("http", "http", 1),
		httpProxy("http 2", "http", 2),
		httpProxy("http 3", "http", 3),
		httpProxy("mixed http", "mixed", 1),
		{
			name:     "mixed socks",
			inbounds: func(port int) []hObject { return at("mixed", port) },
			user:     loginUser,
			outbound: func(port int, u hLiveUser) []hObject { return to("socks", port, loginUser(u)) },
			udp:      true,
		},
		wireguard("wireguard", nil),
		wireguard("awg", hObject{"awg": hObject{
			"jc": 3, "jmin": 40, "jmax": 70, "s1": 15, "s2": 18, "s4": 20, "h1": "1111111", "h2": "2222222", "h3": "3333333", "h4": "4444444-5555555",
		}}),
		openvpn("udp"),
		openvpn("tcp"),
		{
			name:     "ssh",
			inbounds: func(port int) []hObject { return at("ssh", port, hObject{"host_key": []string{hostKey}}) },
			user:     func(u hLiveUser) hObject { return hObject{"user": u.name, "password": u.uuid} },
			outbound: func(port int, u hLiveUser) []hObject {
				return to("ssh", port, hObject{"user": u.name, "password": u.uuid})
			},
		},
	}, hLiveVPNs(t)...)
}

func hPeerKey(seed string) wgtypes.Key {
	hash := sha256.Sum256([]byte(seed))
	key, _ := wgtypes.NewKey(hash[:])
	key[0] &= 248
	key[31] = key[31]&127 | 64
	return key
}

func hPeerAddress(u hLiveUser) string {
	hash := sha256.Sum256([]byte(u.uuid))
	return fmt.Sprintf("10.9.%d.%d", hash[0]|1, hash[1]) // never the server's /24
}

func hSSHKey(t *testing.T) string {
	t.Helper()
	_, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	block, err := ssh.MarshalPrivateKey(private, "")
	require.NoError(t, err)
	return string(pem.EncodeToMemory(block))
}

// hLiveServer is a running server whose users can be changed.
type hLiveServer struct {
	*testing.T
	box      *box.Box
	ctx      context.Context
	protocol hLiveProtocol
	port     int
	apiPort  int
	clients  []*box.Box
	running  map[string]adapter.Outbound // by uuid
}

func (s *hLiveServer) config(users ...hLiveUser) string {
	inbounds := s.protocol.inbounds(s.port)
	list := make([]hObject, 0)
	for _, user := range users {
		list = append(list, s.protocol.user(user))
	}
	field, kind := "users", "inbounds"
	if s.protocol.field != "" {
		field = s.protocol.field
	}
	if s.protocol.tunnel.IsValid() {
		kind = "endpoints"
	}
	inbounds[len(inbounds)-1][field] = list
	content, err := json.Marshal(hObject{
		"log": hObject{"disabled": true}, kind: inbounds, "outbounds": []hObject{{"type": "direct", "tag": "direct"}},
		"route": hObject{"rules": []hObject{{"port": 1, "action": "reject"}}}, // the URL tests of the clients
		"experimental": hObject{"v2ray_api": hObject{
			"listen": fmt.Sprint("127.0.0.1:", s.apiPort), "stats": hObject{"enabled": true, "all_users": true},
		}},
	})
	require.NoError(s, err)
	return string(content)
}

func hStartLiveBox(t *testing.T, ctx context.Context, config string) *box.Box {
	t.Helper()
	instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, config)})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())
	return instance
}

// startClient starts the outbounds only: the URL tests of a running box are traffic of the user too.
func (p hLiveProtocol) startClient(config string) (*box.Box, adapter.Outbound, error) {
	ctx := include.Context(context.Background())
	options, err := sJSON.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
	if err != nil {
		return nil, nil, err
	}
	client, err := box.New(box.Options{Context: ctx, Options: options})
	if err != nil {
		return nil, nil, err
	}
	if p.tunnel.IsValid() {
		err = client.Start()
	} else {
		err = client.PreStart()
	}
	if err != nil {
		return nil, nil, err
	}
	outbound, _ := client.Outbound().Outbound("out")
	if p.tunnel.IsValid() {
		outbound = &hTunnel{Outbound: outbound, client: client, server: p.tunnel}
	}
	return client, outbound, nil
}

// hTunnel is the client of a tunnel. What it dials on this host is behind the server's own address.
type hTunnel struct {
	adapter.Outbound
	client *box.Box
	server netip.Addr
	access sync.Mutex
	opened []io.Closer
}

func (c *hTunnel) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	for {
		conn, err := c.Outbound.DialContext(ctx, network, M.SocksaddrFrom(c.server, destination.Port))
		if err != nil && strings.Contains(err.Error(), "not ready") && ctx.Err() == nil {
			time.Sleep(20 * time.Millisecond)
			continue
		}
		if err == nil {
			c.access.Lock()
			c.opened = append(c.opened, conn)
			c.access.Unlock()
		}
		return conn, err
	}
}

func (c *hTunnel) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	conn, err := c.Outbound.ListenPacket(ctx, M.SocksaddrFrom(c.server, destination.Port))
	if err != nil {
		return nil, err
	}
	return hTunnelPacketConn{conn, c.server}, nil
}

type hTunnelPacketConn struct {
	net.PacketConn
	server netip.Addr
}

func (c hTunnelPacketConn) WriteTo(content []byte, to net.Addr) (int, error) {
	return c.PacketConn.WriteTo(content, M.SocksaddrFrom(c.server, M.SocksaddrFromNet(to).Port).UDPAddr())
}

// close ends the connections first: a tunnel that is only gone says nothing to the server.
func (c *hTunnel) close() {
	c.access.Lock()
	for _, conn := range c.opened {
		conn.Close()
	}
	c.access.Unlock()
	time.Sleep(300 * time.Millisecond)
	c.client.Close()
}

func (s *hLiveServer) disconnect(user hLiveUser) {
	if tunnel, isTunnel := s.running[user.uuid].(*hTunnel); isTunnel {
		tunnel.close()
		delete(s.running, user.uuid)
	}
}

func hStartLiveServer(t *testing.T, protocol hLiveProtocol, users ...hLiveUser) *hLiveServer {
	server := &hLiveServer{T: t, protocol: protocol, port: hFreePort(t), apiPort: hFreeTCPPort(t), running: make(map[string]adapter.Outbound), ctx: include.Context(context.Background())}
	server.box = hStartLiveBox(t, server.ctx, server.config(users...))
	return server
}

func (s *hLiveServer) update(users ...hLiveUser) box.HotReloadResult {
	s.Helper()
	options := hParseOptions(s.T, s.ctx, s.config(users...))
	result, err := s.box.HotReloadWithResult(context.Background(), &options)
	require.NoError(s, err)
	return result
}

// traffic is what each user sent and received, as the counters say.
func (s *hLiveServer) traffic() map[string]int64 {
	s.Helper()
	conn, err := grpc.NewClient(fmt.Sprint("127.0.0.1:", s.apiPort), grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(s, err)
	defer conn.Close()
	var response v2rayapi.QueryStatsResponse
	err = conn.Invoke(context.Background(), "/v2ray.core.app.stats.command.StatsService/QueryStats", &v2rayapi.QueryStatsRequest{Pattern: "user>>>"}, &response)
	require.NoError(s, err)
	users := make(map[string]int64)
	for _, stat := range response.Stat {
		users[strings.Split(stat.Name, ">>>")[1]] += stat.Value
	}
	return users
}

// settledTraffic is traffic once the connections that just ended are counted to their last byte.
func (s *hLiveServer) settledTraffic() map[string]int64 {
	s.Helper()
	last := s.traffic()
	for range 20 {
		time.Sleep(200 * time.Millisecond)
		now := s.traffic()
		if maps.Equal(last, now) {
			return now
		}
		last = now
	}
	require.Fail(s, "the counters do not stop")
	return nil
}

// openConnections is how many connections the inbound has noted, to see that it forgets them.
func (s *hLiveServer) openConnections() int {
	s.Helper()
	var server any
	var loaded bool
	if s.protocol.tunnel.IsValid() {
		server, loaded = s.box.Outbound().Outbound("in")
	} else {
		server, loaded = s.box.Inbound().Get("in")
	}
	require.True(s, loaded)
	for _, field := range []string{"hUsers", "peerUsers", "authenticator"} {
		users := reflect.ValueOf(server).Elem().FieldByName(field)
		if !users.IsValid() {
			continue
		}
		switch users.Type() {
		case reflect.TypeFor[*boxInbound.Users]():
			return (*boxInbound.Users)(users.UnsafePointer()).Count()
		case reflect.TypeFor[*boxInbound.Logins]():
			return (*boxInbound.Logins)(users.UnsafePointer()).Count()
		case reflect.TypeFor[*peeruser.Users]():
			return (*peeruser.Users)(users.UnsafePointer()).Count()
		case reflect.TypeFor[*vpnuser.Users]():
			return (*vpnuser.Users)(users.UnsafePointer()).Count()
		}
	}
	require.Fail(s, "no users in the server")
	return 0
}

func (s *hLiveServer) clientConfig(user hLiveUser) string {
	s.Helper()
	config := hObject{"log": hObject{"disabled": true}, "outbounds": s.protocol.outbound(s.port, user)}
	if s.protocol.tunnel.IsValid() {
		const nowhere = "http://10.9.0.1:1/"
		config = hObject{
			"log": hObject{"disabled": true}, "endpoints": s.protocol.outbound(s.port, user),
			"experimental": hObject{"monitoring": hObject{"urls": []string{nowhere}, "ipinfo_url": nowhere}},
		}
	}
	content, err := json.Marshal(config)
	require.NoError(s, err)
	return string(content)
}

func (s *hLiveServer) client(user hLiveUser) adapter.Outbound {
	s.Helper()
	if s.protocol.tunnel.IsValid() {
		s.disconnect(user) // two devices with one key take the tunnel from each other
	}
	client, outbound, err := s.protocol.startClient(s.clientConfig(user))
	require.NoError(s, err)
	s.running[user.uuid] = outbound
	s.Cleanup(func() { client.Close() })
	s.clients = append(s.clients, client)
	return outbound
}

// hLiveEcho is a server that sends back what it gets, and knows how many connections are open.
type hLiveEcho struct {
	M.Socksaddr
	open atomic.Int32
}

// waitOpen waits for the connections of a removed user to end: the reload does not wait for it.
func (e *hLiveEcho) waitOpen(t *testing.T, count int32, message string) {
	t.Helper()
	require.Eventually(t, func() bool { return e.open.Load() == count }, 2*time.Second, 10*time.Millisecond, message)
}

func hEchoTCP(t *testing.T) *hLiveEcho {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	echo := &hLiveEcho{Socksaddr: M.SocksaddrFromNet(listener.Addr())}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			echo.open.Add(1)
			go func() {
				defer echo.open.Add(-1)
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	return echo
}

func hEchoUDP(t *testing.T) M.Socksaddr {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	go func() {
		buffer := make([]byte, 2000)
		for {
			n, from, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			conn.WriteTo(buffer[:n], from)
		}
	}()
	return M.SocksaddrFromNet(conn.LocalAddr())
}

func hDialTCP(outbound adapter.Outbound, to *hLiveEcho) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := outbound.DialContext(ctx, N.NetworkTCP, to.Socksaddr)
	if err != nil {
		return nil, err
	}
	if err = hExchange(conn, 100); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// hExchange sends bytes and wants the same back.
func hExchange(conn net.Conn, size int) error {
	sent, got := make([]byte, size), make([]byte, size)
	rand.Read(sent)
	return hWithin(5*time.Second, conn, func() error {
		written := make(chan error, 1)
		go func() {
			_, err := conn.Write(sent)
			written <- err
		}()
		if _, err := io.ReadFull(conn, got); err != nil {
			return err
		}
		if string(got) != string(sent) {
			return io.ErrUnexpectedEOF
		}
		return <-written
	})
}

var errHTooLate = errors.New("nothing happened in time")

// hWithin is a deadline for connections that have none of their own (WebSocket, gRPC, XHTTP): it closes
// the connection when do does not end in time.
func hWithin(timeout time.Duration, conn io.Closer, do func() error) error {
	done := make(chan error, 1)
	go func() { done <- do() }()
	select {
	case err := <-done:
		return err
	case <-time.After(timeout):
		conn.Close()
		return errHTooLate
	}
}

func hExchangeUDP(conn net.PacketConn, to M.Socksaddr) error {
	return hWithin(3*time.Second, conn, func() error {
		stop, stopped := make(chan struct{}), make(chan struct{})
		// The next exchange writes too, and not every client allows two at once.
		defer func() { close(stop); <-stopped }()
		go func() {
			defer close(stopped)
			for {
				conn.WriteTo([]byte("hello"), to.UDPAddr())
				select {
				case <-stop:
					return
				case <-time.After(700 * time.Millisecond):
				}
			}
		}()
		buffer := make([]byte, 100)
		n, _, err := conn.ReadFrom(buffer)
		if err == nil && string(buffer[:n]) != "hello" {
			err = io.ErrUnexpectedEOF
		}
		return err
	})
}

// Anna goes, Cleo comes in her place at the start of the list, and Ben must not notice.
func TestH_LiveUsers(t *testing.T) {
	for _, protocol := range hLiveProtocols(t) {
		t.Run(protocol.name, func(t *testing.T) {
			t.Parallel()
			server := hStartLiveServer(t, protocol, hAnna, hBen)
			echo, echoUDP := hEchoTCP(t), hEchoUDP(t)
			anna, ben, cleo := server.client(hAnna), server.client(hBen), server.client(hCleo)
			annaConn, err := hDialTCP(anna, echo)
			require.NoError(t, err, "anna")
			benConn, err := hDialTCP(ben, echo)
			require.NoError(t, err, "ben")
			_, err = hDialTCP(cleo, echo)
			require.Error(t, err, "cleo is not there yet")
			var annaUDP, benUDP net.PacketConn
			if protocol.udp {
				annaUDP, err = anna.ListenPacket(context.Background(), echoUDP)
				require.NoError(t, err)
				require.NoError(t, hExchangeUDP(annaUDP, echoUDP), "anna, udp")
				benUDP, err = ben.ListenPacket(context.Background(), echoUDP)
				require.NoError(t, err)
				require.NoError(t, hExchangeUDP(benUDP, echoUDP), "ben, udp")
			}

			result := server.update(hCleo, hBen)
			require.Equal(t, []string{"in"}, result.Users)
			require.True(t, result.Inbounds.IsEmpty(), "%+v", result.Inbounds)
			require.True(t, result.Outbounds.IsEmpty(), "%+v", result.Outbounds)

			echo.waitOpen(t, 1, "the server goes on with anna's connection")
			if protocol.tunnel.IsValid() { // her tunnel is gone, and nothing can tell her
				require.Error(t, hExchange(annaConn, 100), "anna's connection is still open")
			} else {
				err = hWithin(5*time.Second, annaConn, func() error {
					_, err := annaConn.Read(make([]byte, 1))
					return err
				})
				require.Error(t, err)
				require.NotErrorIs(t, err, errHTooLate, "anna's connection is still open")
			}
			_, err = hDialTCP(anna, echo)
			require.Error(t, err, "anna still gets in, over the session she has")
			if protocol.udp {
				require.Error(t, hExchangeUDP(annaUDP, echoUDP), "anna, udp")
			}
			_, err = hDialTCP(server.client(hAnna), echo)
			require.Error(t, err, "anna still gets in")
			before := server.settledTraffic()

			require.NoError(t, hExchange(benConn, 100_000), "ben was disconnected")
			another, err := hDialTCP(ben, echo)
			require.NoError(t, err, "ben, a second connection")
			defer another.Close()
			if protocol.holdsRefused {
				cleo = server.client(hCleo)
			}
			cleoConn, err := hDialTCP(cleo, echo)
			require.NoError(t, err, "cleo")
			require.NoError(t, hExchange(cleoConn, 10_000))
			if protocol.udp {
				require.NoError(t, hExchangeUDP(benUDP, echoUDP), "ben, udp")
			}
			if protocol.name != "shadowtls" { // there the inner inbound has the last word about the user
				after := server.settledTraffic()
				require.Equal(t, before["anna"], after["anna"], "somebody else's traffic")
				require.InDelta(t, 200_200, after["ben"]-before["ben"], 100) // and a few datagrams
				require.InDelta(t, 20_200, after["cleo"], 100)
			}

			server.update(hAnna, hCleo, hBen)
			_, err = hDialTCP(server.client(hAnna), echo)
			require.NoError(t, err, "anna is back")
			require.NoError(t, hExchange(benConn, 1000), "ben was disconnected")

			// a list the inbound cannot take leaves the one it has
			broken := hParseOptions(t, server.ctx, server.config(hAnna, hCleo, hBen, hLiveUser{name: "dora"}))
			if err = server.box.HotReload(context.Background(), &broken); err != nil {
				require.NoError(t, hExchange(benConn, 1000), "ben was disconnected")
				_, err = hDialTCP(server.client(hAnna), echo)
				require.NoError(t, err, "anna, after a refused list")
			} else {
				t.Log("takes a user without a secret")
			}

			// another secret is another user
			changed := hLiveUser{hBen.name, "44444444-4444-4444-8444-444444444444"}
			server.update(hAnna, hCleo, changed)
			_, err = hDialTCP(ben, echo)
			require.Error(t, err, "the old secret still works")
			_, err = hDialTCP(server.client(changed), echo)
			require.NoError(t, err, "the new secret does not work")
			for _, user := range []hLiveUser{hAnna, hBen, hCleo, changed} {
				server.disconnect(user)
			}
			for _, client := range server.clients {
				client.Close()
			}
			datagrams := 0
			if protocol.name == "awg" { // they stay for 5 minutes, and it has no udp_timeout
				datagrams = 1
			}
			require.Eventually(t, func() bool { return server.openConnections() <= datagrams }, 20*time.Second, 100*time.Millisecond,
				"ended connections are kept")
		})
	}
}

// A user with another name and the same secret goes on with the session it has: the client knows nothing of the change.
func TestH_LiveUsersWithAnotherName(t *testing.T) {
	for _, protocol := range hLiveProtocols(t) {
		if protocol.namesLogin() {
			continue
		}
		t.Run(protocol.name, func(t *testing.T) {
			t.Parallel()
			server := hStartLiveServer(t, protocol, hAnna, hBen)
			echo := hEchoTCP(t)
			anna, ben := server.client(hAnna), server.client(hBen)
			annaConn, err := hDialTCP(anna, echo)
			require.NoError(t, err)
			benConn, err := hDialTCP(ben, echo)
			require.NoError(t, err)

			result := server.update(hBen, hLiveUser{"anna.vip", hAnna.uuid})
			require.Equal(t, []string{"in"}, result.Users)
			require.NoError(t, hExchange(benConn, 1000), "ben was disconnected")
			err = hWithin(5*time.Second, annaConn, func() error {
				_, err := annaConn.Read(make([]byte, 1))
				return err
			})
			require.Error(t, err)
			require.NotErrorIs(t, err, errHTooLate, "what was open under the old name has the old rules")
			another, err := hDialTCP(anna, echo)
			require.NoError(t, err, "anna's client has to wait")
			require.NoError(t, hExchange(another, 10_000))
			if protocol.name != "shadowtls" { // there the inner inbound has the last word about the user
				require.InDelta(t, 20_000, server.settledTraffic()["anna.vip"], 300)
			}
		})
	}
}

// Naive's client is Chromium, so this speaks its handshake itself: CONNECT over HTTP/2 with a login.
func TestH_LiveUsersNaive(t *testing.T) {
	certificate, key := hSelfSignedPEM(t)
	protocol := hLiveProtocol{
		inbounds: func(port int) []hObject {
			return []hObject{{
				"type": "naive", "tag": "in", "listen": "127.0.0.1", "listen_port": port, "network": "tcp",
				"tls": hObject{"enabled": true, "certificate": []string{certificate}, "key": []string{key}},
			}}
		},
		user: func(u hLiveUser) hObject { return hObject{"username": u.name, "password": u.uuid} },
	}
	server := hStartLiveServer(t, protocol, hAnna, hBen)
	echo := hEchoTCP(t)
	transport := &http2.Transport{TLSClientConfig: hInsecureTLS()}
	defer transport.CloseIdleConnections()
	open := func(u hLiveUser) (int, io.ReadCloser, *io.PipeWriter) {
		reader, writer := io.Pipe()
		request := &http.Request{
			Method: http.MethodConnect, URL: &url.URL{Scheme: "https", Host: fmt.Sprint("127.0.0.1:", server.port)}, Host: echo.String(),
			Header: http.Header{
				"Padding":             {"xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"},
				"Proxy-Authorization": {"Basic " + base64.StdEncoding.EncodeToString([]byte(u.name+":"+u.uuid))},
			},
			Body: reader,
		}
		response, err := transport.RoundTrip(request)
		require.NoError(t, err)
		return response.StatusCode, response.Body, writer
	}
	exchange := func(body io.Reader, writer io.Writer) error {
		// length, padding length, data
		if _, err := writer.Write([]byte{0, 5, 0, 'h', 'e', 'l', 'l', 'o'}); err != nil {
			return err
		}
		header := make([]byte, 3)
		if _, err := io.ReadFull(body, header); err != nil {
			return err
		}
		_, err := io.ReadFull(body, make([]byte, int(header[0])<<8+int(header[1])+int(header[2])))
		return err
	}
	status, annaBody, annaWriter := open(hAnna)
	require.Equal(t, 200, status)
	require.NoError(t, exchange(annaBody, annaWriter))
	status, benBody, benWriter := open(hBen)
	require.Equal(t, 200, status)
	require.NoError(t, exchange(benBody, benWriter))

	require.Equal(t, []string{"in"}, server.update(hCleo, hBen).Users)
	echo.waitOpen(t, 1, "the server goes on with anna's stream")
	require.Error(t, exchange(annaBody, annaWriter), "anna's stream is still open")
	status, _, _ = open(hAnna)
	require.Equal(t, 407, status)
	require.NoError(t, exchange(benBody, benWriter), "ben was disconnected, on the same HTTP/2 connection")
	status, _, _ = open(hCleo)
	require.Equal(t, 200, status)
}

// Everything but the users still replaces the inbound.
func TestH_LiveUsersWithAnotherChange(t *testing.T) {
	protocol := hLiveProtocols(t)[0]
	server := hStartLiveServer(t, protocol, hAnna)
	server.port = hFreeTCPPort(t)
	result := server.update(hAnna, hBen)
	require.Empty(t, result.Users)
	require.Equal(t, []string{"in"}, result.Inbounds.Replaced)
	_, err := hDialTCP(server.client(hBen), hEchoTCP(t))
	require.NoError(t, err)
}

func hLiveProtocolOf(t *testing.T, name string) hLiveProtocol {
	for _, protocol := range hLiveProtocols(t) {
		if protocol.name == name {
			return protocol
		}
	}
	require.Fail(t, "no protocol "+name)
	return hLiveProtocol{}
}

// What a running inbound cannot do replaces it, and works too.
func TestH_LiveUsersThatReplace(t *testing.T) {
	t.Run("vmess with alterId", func(t *testing.T) {
		protocol := hLiveProtocolOf(t, "vmess")
		user := protocol.user
		protocol.user = func(u hLiveUser) hObject {
			if u == hCleo {
				return hWith(user(u), hObject{"alterId": 1})
			}
			return user(u)
		}
		server := hStartLiveServer(t, protocol, hAnna)
		require.Equal(t, []string{"in"}, server.update(hAnna, hCleo).Inbounds.Replaced)
		require.Equal(t, []string{"in"}, server.update(hAnna, hBen).Inbounds.Replaced)
		require.Equal(t, []string{"in"}, server.update(hAnna).Users)
		_, err := hDialTCP(server.client(hAnna), hEchoTCP(t))
		require.NoError(t, err)
	})
	t.Run("mieru with another password", func(t *testing.T) {
		server := hStartLiveServer(t, hLiveProtocolOf(t, "mieru TCP"), hAnna, hBen)
		echo := hEchoTCP(t)
		ben := server.client(hBen)
		_, err := hDialTCP(ben, echo)
		require.NoError(t, err)
		require.Equal(t, []string{"in"}, server.update(hAnna).Users)
		// ben comes back, and his old client still has the connection it logged in on
		changed := hLiveUser{hBen.name, hCleo.uuid}
		require.Equal(t, []string{"in"}, server.update(hAnna, changed).Inbounds.Replaced)
		_, err = hDialTCP(ben, echo)
		require.Error(t, err, "the old password still works")
		_, err = hDialTCP(server.client(changed), echo)
		require.NoError(t, err)
	})
	t.Run("shadowsocks without users", func(t *testing.T) {
		server := hStartLiveServer(t, hLiveProtocolOf(t, "shadowsocks"), hAnna)
		require.Equal(t, []string{"in"}, server.update().Inbounds.Replaced)
		require.Equal(t, []string{"in"}, server.update(hBen).Inbounds.Replaced)
		_, err := hDialTCP(server.client(hBen), hEchoTCP(t))
		require.NoError(t, err)
	})
}

// Users without a name are different users too.
func TestH_LiveUsersWithoutNames(t *testing.T) {
	for _, name := range []string{"vless", "shadowtls", "hysteria2"} {
		t.Run(name, func(t *testing.T) {
			anna, ben := hLiveUser{uuid: hAnna.uuid}, hLiveUser{uuid: hBen.uuid}
			server := hStartLiveServer(t, hLiveProtocolOf(t, name), anna, ben)
			echo := hEchoTCP(t)
			annaConn, err := hDialTCP(server.client(anna), echo)
			require.NoError(t, err)
			benConn, err := hDialTCP(server.client(ben), echo)
			require.NoError(t, err)
			require.Equal(t, []string{"in"}, server.update(ben).Users)
			echo.waitOpen(t, 1, "the server goes on with anna's connection")
			require.Error(t, hExchange(annaConn, 100))
			require.NoError(t, hExchange(benConn, 100_000), "ben was disconnected")
		})
	}
}

// Users change all the time while Ben connects, over the session he has and with new ones. With -race it
// names Service.UpdateUsers of sing-quic (Hysteria, Hysteria2, TUIC), which sets the list without a lock.
func TestH_LiveUsersUnderLoad(t *testing.T) {
	for _, protocol := range hLiveProtocols(t) {
		t.Run(protocol.name, func(t *testing.T) {
			// each has one session at a time: a WireGuard peer cannot have more
			stay := []hLiveUser{hBen}
			for i := range 4 {
				stay = append(stay, hLiveUser{fmt.Sprint("dora", i), fmt.Sprintf("5555555%d-5555-4555-8555-555555555555", i)})
			}
			server := hStartLiveServer(t, protocol, stay...)
			echo := hEchoTCP(t)
			ben := server.client(hBen)
			steady, err := hDialTCP(ben, echo)
			require.NoError(t, err)
			ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
			defer stop()
			var load errgroup.Group
			var sessions atomic.Int32
			load.Go(func() error {
				for ctx.Err() == nil {
					conn, err := hDialTCP(ben, echo)
					if err != nil {
						return fmt.Errorf("the session he has: %w", err)
					}
					conn.Close()
				}
				return nil
			})
			for _, dora := range stay[1:] {
				clientConfig := server.clientConfig(dora)
				load.Go(func() error {
					for ctx.Err() == nil {
						if err := hNewSession(protocol, clientConfig, echo); err != nil {
							return fmt.Errorf("a new session: %w", err)
						}
						sessions.Add(1)
					}
					return nil
				})
			}
			changes := 0
			for ; ctx.Err() == nil; changes++ {
				list := stay
				if changes%2 == 0 {
					list = append([]hLiveUser{hCleo, hAnna}, stay...)
				}
				server.update(list...)
				time.Sleep(time.Millisecond)
			}
			require.NoError(t, load.Wait(), "ben, after %d changes", changes)
			require.NoError(t, hExchange(steady, 1000), "ben's first connection, after %d changes", changes)
			t.Log(changes, " changes, ", sessions.Load(), " new sessions")
		})
	}
}

func hNewSession(protocol hLiveProtocol, clientConfig string, to *hLiveEcho) error {
	client, outbound, err := protocol.startClient(clientConfig)
	if err != nil {
		return err
	}
	defer client.Close()
	conn, err := hDialTCP(outbound, to)
	if err != nil {
		return err
	}
	conn.Close()
	if tunnel, isTunnel := outbound.(*hTunnel); isTunnel {
		tunnel.close()
	}
	return nil
}

func hInsecureTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2"}}
}
