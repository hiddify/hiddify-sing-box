package box_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

const hWebRTCObfs = `"obfs": {"type": "webrtc", "password": "obfs-secret"}`

func hHysteria2ObfsServer(t *testing.T, tlsConfig string, more string) (port int) {
	port = hFreePort(t)
	hStartInteropBox(t, `{"log": {"disabled": true}, "outbounds": [{"type": "direct"}], "inbounds": [{"type": "hysteria2", "listen": "127.0.0.1",
		"listen_port": `+strconv.Itoa(port)+`, "users": [{"password": "secret"}], `+tlsConfig+`, `+more+`}]}`, nil)
	return
}

func hHysteria2ObfsClient(t *testing.T, port int, tlsConfig string, more string) (socksPort int) {
	socksPort = hFreeTCPPort(t)
	hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(socksPort)+`}],
		"outbounds": [{"type": "hysteria2", "server": "127.0.0.1", "server_port": `+strconv.Itoa(port)+`, "password": "secret", `+tlsConfig+`, `+more+`}]}`, nil)
	return
}

// Hysteria2 with obfs webrtc, on both sides, and as the finalmask that it is.
func TestH_Hysteria2WebRTC(t *testing.T) {
	echo := hStartEcho(t)
	serverTLS, clientTLS, _, _ := hHysteria2Certificate(t)
	const mask = `"finalmask": {"udp": [{"type": "webrtc", "settings": {"password": "obfs-secret"}}]}`
	port := hHysteria2ObfsServer(t, serverTLS, hWebRTCObfs)
	hEchoThroughSOCKS(t, hHysteria2ObfsClient(t, port, clientTLS, hWebRTCObfs), echo)
	hEchoThroughSOCKS(t, hHysteria2ObfsClient(t, port, clientTLS, mask), echo)
}

func hStartProgram(t *testing.T, variable string, config string, arguments func(path string) []string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(path, []byte(config), 0o600))
	command := exec.Command(os.Getenv(variable), arguments(path)...)
	output, err := os.Create(filepath.Join(t.TempDir(), "output"))
	require.NoError(t, err)
	command.Stdout, command.Stderr = output, output
	require.NoError(t, command.Start())
	t.Cleanup(func() {
		command.Process.Kill()
		command.Wait()
		if t.Failed() {
			content, _ := os.ReadFile(output.Name())
			t.Log(string(content))
		}
	})
	time.Sleep(3 * time.Second)
}

// With mihomo's Hysteria2 (HIDDIFY_MIHOMO, from its pull request 3738), in both directions.
func TestH_MihomoHysteria2WebRTC(t *testing.T) {
	if os.Getenv("HIDDIFY_MIHOMO") == "" {
		t.Skip("HIDDIFY_MIHOMO is not set")
	}
	echo := hStartEcho(t)
	serverTLS, clientTLS, cert, key := hHysteria2Certificate(t)
	run := func(path string) []string { return []string{"-d", filepath.Dir(path), "-f", path} }
	t.Run("server", func(t *testing.T) {
		port := hFreePort(t)
		hStartProgram(t, "HIDDIFY_MIHOMO", `
log-level: debug
mode: direct
listeners:
  - {name: hy2, type: hysteria2, listen: 127.0.0.1, port: `+strconv.Itoa(port)+`, users: {u: secret}, obfs: webrtc, obfs-password: obfs-secret, certificate: `+cert+`, private-key: `+key+`, alpn: [h3]}
`, func(path string) []string {
			os.Setenv("SAFE_PATHS", filepath.Dir(cert)+":"+filepath.Dir(key))
			return run(path)
		})
		hEchoThroughSOCKS(t, hHysteria2ObfsClient(t, port, clientTLS, hWebRTCObfs), echo)
	})
	t.Run("client", func(t *testing.T) {
		port, socksPort := hHysteria2ObfsServer(t, serverTLS, hWebRTCObfs), hFreeTCPPort(t)
		hStartProgram(t, "HIDDIFY_MIHOMO", `
log-level: debug
mode: rule
mixed-port: `+strconv.Itoa(socksPort)+`
proxies:
  - {name: hy2, type: hysteria2, server: 127.0.0.1, port: `+strconv.Itoa(port)+`, password: secret, obfs: webrtc, obfs-password: obfs-secret, skip-cert-verify: true, alpn: [h3]}
rules: ["MATCH,hy2"]
`, run)
		hEchoThroughSOCKS(t, socksPort, echo)
	})
}

// With Aetheria (HIDDIFY_AETHERIA), where the format comes from, in both directions. Its obfs has the password of
// the connection.
func TestH_AetheriaWebRTC(t *testing.T) {
	if os.Getenv("HIDDIFY_AETHERIA") == "" {
		t.Skip("HIDDIFY_AETHERIA is not set")
	}
	echo := hStartEcho(t)
	serverTLS, clientTLS, cert, key := hHysteria2Certificate(t)
	t.Run("server", func(t *testing.T) {
		port := hFreePort(t)
		hStartProgram(t, "HIDDIFY_AETHERIA", `
listen: 127.0.0.1:`+strconv.Itoa(port)+`
obfs: {type: webrtc, strict: true}
tls: {cert: `+cert+`, key: `+key+`}
auth: {type: password, password: secret}
`, func(path string) []string { return []string{"server", "--disable-update-check", "-c", path} })
		hEchoThroughSOCKS(t, hHysteria2ObfsClient(t, port, clientTLS, `"obfs": {"type": "webrtc"}`), echo)
	})
	t.Run("client", func(t *testing.T) {
		port, socksPort := hHysteria2ObfsServer(t, serverTLS, `"obfs": {"type": "webrtc", "password": "secret"}`), hFreeTCPPort(t)
		hStartProgram(t, "HIDDIFY_AETHERIA", `
server: 127.0.0.1:`+strconv.Itoa(port)+`
auth: secret
obfs: {type: webrtc}
tls: {sni: example.com, insecure: true}
socks5: {listen: 127.0.0.1:`+strconv.Itoa(socksPort)+`}
`, func(path string) []string { return []string{"client", "--disable-update-check", "-c", path} })
		hEchoThroughSOCKS(t, socksPort, echo)
	})
}
