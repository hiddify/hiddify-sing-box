//go:build with_quic

package box_test

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"io"
	"net"
	"strconv"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/juicity"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
)

const hJuicityPassword = "hiddify-juicity"

// hJuicityCertHash is the pinned_certchain_sha256 of a one-certificate PEM chain.
func hJuicityCertHash(t *testing.T, certPEM string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(certPEM))
	require.NotNil(t, block)
	_, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	return base64.URLEncoding.EncodeToString(juicity.CertChainHash([][]byte{block.Bytes}))
}

// hJuicityJSON is value as a JSON string. (hJSONString needs with_kcp.)
func hJuicityJSON(value string) string {
	content, _ := json.Marshal(value)
	return string(content)
}

// hJuicityFreePort is a free UDP port. (hFreeUDPPort needs with_wireguard.)
func hJuicityFreePort(t *testing.T) int {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer conn.Close()
	return conn.LocalAddr().(*net.UDPAddr).Port
}

// hStartUDPEcho answers every UDP packet with its payload.
func hStartUDPEcho(t *testing.T) string {
	t.Helper()
	echo, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { echo.Close() })
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, addr, err := echo.ReadFrom(buffer)
			if err != nil {
				return
			}
			echo.WriteTo(buffer[:n], addr)
		}
	}()
	return echo.LocalAddr().String()
}

// hUDPEchoThroughSOCKS sends packets of several sizes through a SOCKS5 UDP association to each
// echo server, on one association, and checks the replies and where they come from.
func hUDPEchoThroughSOCKS(t *testing.T, proxyPort int, echoAddresses ...string) {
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
		for _, size := range []int{1, 600, 1200, 1400} {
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

// hJuicityBox starts a box with a Juicity inbound and an outbound to it behind a mixed inbound,
// and returns the mixed port. inbound and outbound are extra JSON fields, each starting with ",".
func hJuicityBox(t *testing.T, inbound, outbound string) int {
	t.Helper()
	certPEM, keyPEM := hSelfSignedPEM(t)
	juicityPort := hJuicityFreePort(t)
	mixedPort := hFreeTCPPort(t)
	hStartInteropBox(t, hJuicityConfig(certPEM, keyPEM, juicityPort, mixedPort, inbound, outbound), nil)
	return mixedPort
}

func hJuicityConfig(certPEM, keyPEM string, juicityPort, mixedPort int, inbound, outbound string) string {
	if outbound == "" {
		outbound = `, "tls": {"server_name": "example.com", "certificate": [` + hJuicityJSON(certPEM) + `]}`
	}
	return `{
		"log": {"disabled": true},
		"inbounds": [
			{"type": "juicity", "tag": "juicity-in", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(juicityPort) + `,
				"users": [{"name": "hiddify", "uuid": "` + hInteropUUID + `", "password": "` + hJuicityPassword + `"}],
				"tls": {"enabled": true, "certificate": [` + hJuicityJSON(certPEM) + `], "key": [` + hJuicityJSON(keyPEM) + `]}` + inbound + `},
			{"type": "mixed", "listen": "127.0.0.1", "listen_port": ` + strconv.Itoa(mixedPort) + `}
		],
		"outbounds": [
			{"type": "juicity", "tag": "juicity", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(juicityPort) + `,
				"uuid": "` + hInteropUUID + `", "password": "` + hJuicityPassword + `"` + outbound + `},
			{"type": "direct", "tag": "direct"}
		],
		"route": {"rules": [{"inbound": "juicity-in", "outbound": "direct"}], "final": "juicity"}
	}`
}

// Juicity between an inbound and an outbound of one box: TCP, and UDP to two destinations on one
// session, with a verified certificate and with each congestion control.
func TestH_Juicity(t *testing.T) {
	echoAddress := hStartEcho(t)
	udpEchoA, udpEchoB := hStartUDPEcho(t), hStartUDPEcho(t)
	for _, variant := range []struct{ name, inbound, outbound string }{
		{"verified", ``, ``},
		{"cubic", `, "congestion_control": "cubic"`, `, "congestion_control": "cubic", "tls": {"insecure": true}`},
		{"new_reno", `, "congestion_control": "new_reno"`, `, "congestion_control": "new_reno", "tls": {"enabled": true, "insecure": true, "alpn": ["h3"]}`},
	} {
		t.Run(variant.name, func(t *testing.T) {
			mixedPort := hJuicityBox(t, variant.inbound, variant.outbound)
			hEchoThroughSOCKS(t, mixedPort, echoAddress)
			hUDPEchoThroughSOCKS(t, mixedPort, udpEchoA, udpEchoB)
		})
	}
}

// pinned_certchain_sha256 accepts the self-signed server with no tls block, and a wrong hash
// refuses it.
func TestH_JuicityPinnedCertChain(t *testing.T) {
	echoAddress := hStartEcho(t)
	certPEM, keyPEM := hSelfSignedPEM(t)
	otherPEM, _ := hSelfSignedPEM(t)
	for _, variant := range []struct {
		name, hash string
		ok         bool
	}{
		{"match", hJuicityCertHash(t, certPEM), true},
		{"mismatch", hJuicityCertHash(t, otherPEM), false},
	} {
		t.Run(variant.name, func(t *testing.T) {
			juicityPort := hJuicityFreePort(t)
			mixedPort := hFreeTCPPort(t)
			hStartInteropBox(t, hJuicityConfig(certPEM, keyPEM, juicityPort, mixedPort, ``, `, "pinned_certchain_sha256": "`+variant.hash+`"`), nil)
			if variant.ok {
				hEchoThroughSOCKS(t, mixedPort, echoAddress)
				hUDPEchoThroughSOCKS(t, mixedPort, hStartUDPEcho(t))
				return
			}
			require.Error(t, hJuicityDialEcho(mixedPort, echoAddress))
		})
	}
}

// hJuicityDialEcho sends one line through the SOCKS proxy to the echo server.
func hJuicityDialEcho(proxyPort int, echoAddress string) error {
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(proxyPort)), socks.Version5, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(echoAddress))
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, err = conn.Write([]byte("hiddify"))
	if err != nil {
		return err
	}
	_, err = io.ReadFull(conn, make([]byte, 7))
	return err
}

// A wrong password or an unknown UUID gets no traffic through.
func TestH_JuicityAuthentication(t *testing.T) {
	echoAddress := hStartEcho(t)
	for _, variant := range []struct{ name, uuid, password string }{
		{"wrong password", hInteropUUID, "wrong"},
		{"unknown uuid", "5c0a3e2c-7a52-4b5f-9f39-4f3d1b3a9d11", hJuicityPassword},
	} {
		t.Run(variant.name, func(t *testing.T) {
			certPEM, keyPEM := hSelfSignedPEM(t)
			juicityPort := hJuicityFreePort(t)
			mixedPort := hFreeTCPPort(t)
			hStartInteropBox(t, `{
				"log": {"disabled": true},
				"inbounds": [
					{"type": "juicity", "tag": "juicity-in", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(juicityPort)+`,
						"users": [{"uuid": "`+hInteropUUID+`", "password": "`+hJuicityPassword+`"}],
						"tls": {"enabled": true, "certificate": [`+hJuicityJSON(certPEM)+`], "key": [`+hJuicityJSON(keyPEM)+`]}},
					{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}
				],
				"outbounds": [
					{"type": "juicity", "tag": "juicity", "server": "127.0.0.1", "server_port": `+strconv.Itoa(juicityPort)+`,
						"uuid": "`+variant.uuid+`", "password": "`+variant.password+`", "tls": {"insecure": true}},
					{"type": "direct", "tag": "direct"}
				],
				"route": {"rules": [{"inbound": "juicity-in", "outbound": "direct"}], "final": "juicity"}
			}`, nil)
			require.Error(t, hJuicityDialEcho(mixedPort, echoAddress))
		})
	}
}

// The reference server allows 100 streams on a connection, and the specification tells the client
// to open another connection then. Here the limit is 3 and 12 connections are open at once.
func TestH_JuicityStreamLimit(t *testing.T) {
	echoAddress := hStartEcho(t)
	mixedPort := hJuicityBox(t, `, "max_concurrent_streams": 3`, ``)
	hJuicityManyStreams(t, mixedPort, echoAddress, 12)
	// the extra connections are gone and the outbound still works
	hEchoThroughSOCKS(t, mixedPort, echoAddress)
}

// A server that speaks first (SSH, SMTP) is reached although the client sends nothing: the
// request goes out alone after a short wait.
func TestH_JuicityServerSpeaksFirst(t *testing.T) {
	hJuicityGreeting(t, hJuicityBox(t, ``, ``))
}

// A config that cannot work fails when it loads.
func TestH_JuicityValidates(t *testing.T) {
	certPEM, keyPEM := hSelfSignedPEM(t)
	serverTLS := `"tls": {"enabled": true, "certificate": [` + hJuicityJSON(certPEM) + `], "key": [` + hJuicityJSON(keyPEM) + `]}`
	for _, variant := range []struct{ name, config, message string }{
		{"outbound uuid", `{"outbounds": [{"type": "juicity", "server": "127.0.0.1", "server_port": 1, "uuid": "not-a-uuid"}]}`, "uuid"},
		{"outbound no uuid", `{"outbounds": [{"type": "juicity", "server": "127.0.0.1", "server_port": 1}]}`, "uuid"},
		{"outbound congestion", `{"outbounds": [{"type": "juicity", "server": "127.0.0.1", "server_port": 1, "uuid": "` + hInteropUUID + `", "congestion_control": "bbr2"}]}`, "congestion"},
		{"outbound pin", `{"outbounds": [{"type": "juicity", "server": "127.0.0.1", "server_port": 1, "uuid": "` + hInteropUUID + `", "pinned_certchain_sha256": "abc"}]}`, "pinned_certchain_sha256"},
		{"outbound pin utls", `{"outbounds": [{"type": "juicity", "server": "127.0.0.1", "server_port": 1, "uuid": "` + hInteropUUID + `", "pinned_certchain_sha256": "` + hJuicityCertHash(t, certPEM) + `", "tls": {"utls": {"enabled": true}}}]}`, "pinned_certchain_sha256"},
		{"inbound tls", `{"inbounds": [{"type": "juicity", "listen_port": 1, "users": [{"uuid": "` + hInteropUUID + `"}]}]}`, "TLS"},
		{"inbound users", `{"inbounds": [{"type": "juicity", "listen_port": 1, ` + serverTLS + `}]}`, "users"},
		{"inbound uuid", `{"inbounds": [{"type": "juicity", "listen_port": 1, "users": [{"uuid": "x"}], ` + serverTLS + `}]}`, "uuid"},
		{"inbound congestion", `{"inbounds": [{"type": "juicity", "listen_port": 1, "users": [{"uuid": "` + hInteropUUID + `"}], "congestion_control": "fast", ` + serverTLS + `}]}`, "congestion"},
	} {
		t.Run(variant.name, func(t *testing.T) {
			ctx := include.Context(context.Background())
			options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(variant.config))
			require.NoError(t, err)
			instance, err := box.New(box.Options{Context: ctx, Options: options})
			if instance != nil {
				instance.Close()
			}
			require.ErrorContains(t, err, variant.message)
		})
	}
}
