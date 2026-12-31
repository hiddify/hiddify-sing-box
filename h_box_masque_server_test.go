//go:build with_masque && with_quic && with_utls

package box_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func hDeviceKey(t *testing.T) (private, public string) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	privateDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	return base64.StdEncoding.EncodeToString(privateDER), base64.StdEncoding.EncodeToString(publicDER)
}

// A client made for Cloudflare's WARP, the masque outbound, connects to our own server with its key, over HTTP/3 and
// HTTP/2, with the names of the settings here and those of GFW-knocker's Xray-core. One whose key the server does not
// know gets nothing (hiddify-core#317).
func TestH_MASQUEServerTakesClientsByKey(t *testing.T) {
	serverPrivate, serverPublic := hDeviceKey(t)
	devicePrivate, devicePublic := hDeviceKey(t)
	strangerPrivate, _ := hDeviceKey(t)
	echo, udpEcho := hStartEcho(t), hStartUDPEcho(t)
	_, echoPort, err := net.SplitHostPort(echo)
	require.NoError(t, err)
	_, udpEchoPort, err := net.SplitHostPort(udpEcho)
	require.NoError(t, err)

	start := func(t *testing.T, server map[string]any) int {
		port := hFreeTCPPort(t)
		for name, value := range map[string]any{"type": "masque-server", "tag": "server", "listen": "127.0.0.1", "listen_port": port, "address": []string{"172.16.0.1/24"}} {
			server[name] = value
		}
		config, err := json.Marshal(map[string]any{
			"log":       map[string]any{"disabled": true},
			"endpoints": []any{server},
			"outbounds": []any{map[string]any{"type": "direct"}},
			"route": map[string]any{"rules": []any{
				map[string]any{"auth_user": []string{"phone"}, "action": "route-options", "override_address": "127.0.0.1"},
			}},
		})
		require.NoError(t, err)
		hStartInteropBox(t, string(config), nil)
		return port
	}
	connect := func(t *testing.T, port int, private, version, extra string) int {
		mixedPort := hFreeTCPPort(t)
		endpoint := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		hStartInteropBox(t, `{"log": {"disabled": true},
			"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
			"outbounds": [{"type": "masque", "vhttp": "`+version+`", "device": {"private_key": "`+private+`", "endpoint_public_key": "`+serverPublic+`",
				"ipv4": "172.16.0.2", "endpoint_v4": "`+endpoint+`", "endpoint_h2_v4": "`+endpoint+`"}`+extra+`}]}`, nil)
		return mixedPort
	}

	ours := start(t, map[string]any{"private_key": serverPrivate, "users": []any{
		map[string]any{"username": "phone", "public_key": devicePublic, "address": []string{"172.16.0.2/32"}},
	}})
	theirs := start(t, map[string]any{"privateKey": serverPrivate, "transport": "both", "clients": []any{
		map[string]any{"email": "phone", "publicKey": devicePublic, "address": []string{"172.16.0.2/32"}},
	}})
	for name, c := range map[string]struct {
		port           int
		version, extra string
	}{
		"h3":                 {ours, "h3", ``},
		"h2":                 {ours, "h2", ``},
		"h3 with a call":     {ours, "h3", `, "finalmask": {"udp": [{"type": "noise", "settings": {"noise": [{"gen": "srtp", "count": 5}]}}]}`},
		"h2 as a browser":    {ours, "h2", `, "tls": {"fingerprint": "chrome"}`},
		"h2 with a ghost":    {ours, "h2", `, "finalmask": {"tcp": [{"type": "ghost", "settings": {"sni": "allowed.example.com", "strict": true}}]}`},
		"h3 with xray names": {theirs, "h3", ``},
		"h2 with xray names": {theirs, "h2", ``},
	} {
		t.Run(name, func(t *testing.T) {
			mixedPort := connect(t, c.port, devicePrivate, c.version, c.extra)
			hEchoThroughSOCKS(t, mixedPort, net.JoinHostPort("198.51.100.7", echoPort))
			hUDPEchoThroughSOCKS(t, mixedPort, net.JoinHostPort("198.51.100.7", udpEchoPort))
		})
	}
	for _, version := range []string{"h3", "h2"} {
		t.Run("stranger over "+version, func(t *testing.T) {
			require.Error(t, hJuicityDialEcho(connect(t, ours, strangerPrivate, version, ``), net.JoinHostPort("198.51.100.7", echoPort)))
		})
	}
}

// A user with a key and no password must not get in with an empty one.
func TestH_MASQUEServerKeyIsNoEmptyPassword(t *testing.T) {
	serverPrivate, _ := hDeviceKey(t)
	_, devicePublic := hDeviceKey(t)
	port := hFreeTCPPort(t)
	hStartInteropBox(t, `{"log": {"disabled": true}, "endpoints": [{"type": "masque-server", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(port)+`,
		"address": "172.16.0.1/24", "private_key": "`+serverPrivate+`", "users": [{"username": "phone", "public_key": "`+devicePublic+`"}, {"username": "other", "password": "secret"}]}]}`, nil)
	for credentials, status := range map[string]int{"phone:": 401, "other:": 401, "other:secret": 101} {
		require.Equal(t, status, hConnectIPStatus(t, port, credentials), credentials)
	}
}

// hConnectIPStatus asks the server for a CONNECT-IP tunnel over HTTP/1.1, without a key.
func hConnectIPStatus(t *testing.T, port int, credentials string) int {
	conn, err := tls.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"http/1.1"}})
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write([]byte("GET /.well-known/masque/ip/*/*/ HTTP/1.1\r\nHost: server\r\nConnection: Upgrade\r\nUpgrade: connect-ip\r\nCapsule-Protocol: ?1\r\n" +
		"Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(credentials)) + "\r\n\r\n"))
	require.NoError(t, err)
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	return response.StatusCode
}
