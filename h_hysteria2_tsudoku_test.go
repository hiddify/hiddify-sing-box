package box_test

import (
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
	"golang.org/x/mod/semver"
)

const hTsudokuUDP = `{"udp": [{"type": "tsudoku", "settings": {"password": "` + hInteropUUID + `", "paddingRate": 0.1}}]}`

func hHysteria2Certificate(t *testing.T) (serverTLS string, clientTLS string, certPath string, keyPath string) {
	keyPEM, certPEM, err := tls.GenerateCertificate(nil, nil, time.Now, "example.com", time.Now().Add(time.Hour))
	require.NoError(t, err)
	certPath, keyPath = filepath.Join(t.TempDir(), "cert.pem"), filepath.Join(t.TempDir(), "key.pem")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
	cert, err := json.Marshal(string(certPEM))
	require.NoError(t, err)
	serverTLS = `"tls": {"enabled": true, "alpn": ["h3"], "certificate_path": "` + certPath + `", "key_path": "` + keyPath + `"}`
	clientTLS = `"tls": {"enabled": true, "alpn": ["h3"], "server_name": "example.com", "certificate": ` + string(cert) + `}`
	return
}

func hHysteria2Server(t *testing.T, tlsConfig string, masks string) (port int) {
	port = hFreePort(t)
	hStartInteropBox(t, `{"log": {"disabled": true}, "outbounds": [{"type": "direct"}], "inbounds": [{"type": "hysteria2", "listen": "127.0.0.1",
		"listen_port": `+strconv.Itoa(port)+`, "users": [{"password": "secret"}], `+tlsConfig+`, "finalmask": `+masks+`}]}`, nil)
	return
}

func hHysteria2Client(t *testing.T, port int, tlsConfig string, masks string) (socksPort int) {
	socksPort = hFreeTCPPort(t)
	hStartInteropBox(t, `{"log": {"disabled": true}, "inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(socksPort)+`}],
		"outbounds": [{"type": "hysteria2", "server": "127.0.0.1", "server_port": `+strconv.Itoa(port)+`, "password": "secret", `+tlsConfig+`, "finalmask": `+masks+`}]}`, nil)
	return
}

// Hysteria2 with the mask tsudoku, as it is and over salamander.
func TestH_Hysteria2Tsudoku(t *testing.T) {
	echo := hStartEcho(t)
	serverTLS, clientTLS, _, _ := hHysteria2Certificate(t)
	for name, masks := range map[string]string{
		"alone":      hTsudokuUDP,
		"salamander": `{"udp": [{"type": "salamander", "settings": {"password": "secret"}}, {"type": "tsudoku", "settings": {"password": "` + hInteropUUID + `", "lowEntropy": true}}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			hEchoThroughSOCKS(t, hHysteria2Client(t, hHysteria2Server(t, serverTLS, masks), clientTLS, masks), echo)
		})
	}
}

// The same with Xray's Hysteria, in both directions.
func TestH_XrayHysteria2Tsudoku(t *testing.T) {
	echo := hStartEcho(t)
	for _, binary := range hXrayBinaries(t) {
		version := hXrayVersion(t, binary)
		if semver.Compare("v"+version, "v26.12.31") < 0 {
			continue
		}
		serverTLS, clientTLS, certPath, keyPath := hHysteria2Certificate(t)
		stream := `"network": "hysteria", "security": "tls", "hysteriaSettings": {"version": 2, "auth": "secret"}, "finalmask": ` + hTsudokuUDP
		t.Run(version+"/server", func(t *testing.T) {
			port := hFreePort(t)
			hStartXray(t, binary, `{"log": {"loglevel": "warning"}, "outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow"}]}}],
				"inbounds": [{"listen": "127.0.0.1", "port": `+strconv.Itoa(port)+`, "protocol": "hysteria", "settings": {"version": 2},
					"streamSettings": {`+stream+`, "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": "`+certPath+`", "keyFile": "`+keyPath+`"}]}}}]}`, 0)
			hEchoThroughSOCKS(t, hHysteria2Client(t, port, clientTLS, hTsudokuUDP), echo)
		})
		t.Run(version+"/client", func(t *testing.T) {
			port, socksPort := hHysteria2Server(t, serverTLS, hTsudokuUDP), hFreeTCPPort(t)
			hStartXray(t, binary, `{"log": {"loglevel": "warning"}, "inbounds": [{"listen": "127.0.0.1", "port": `+strconv.Itoa(socksPort)+`, "protocol": "socks"}],
				"outbounds": [{"protocol": "hysteria", "settings": {"version": 2, "address": "127.0.0.1", "port": `+strconv.Itoa(port)+`},
					"streamSettings": {`+stream+`, "tlsSettings": {"alpn": ["h3"], "serverName": "example.com",
						"certificates": [{"usage": "verify", "certificateFile": "`+certPath+`"}]}}}]}`, socksPort)
			hEchoThroughSOCKS(t, socksPort, echo)
		})
	}
}
