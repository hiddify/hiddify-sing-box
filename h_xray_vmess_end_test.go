package box_test

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"

	"github.com/stretchr/testify/require"
)

// An Xray client gets the whole answer of a VMess server that ends the connection right after it. It lost the last piece
// where the transport gives that piece and the end together: XHTTP over HTTP/3 and HTTP/1.1, and TLS 1.2.
func TestH_XrayVMessAnswerIsComplete(t *testing.T) {
	binaries := hXrayBinaries(t)
	answer := bytes.Repeat([]byte("#"), 200_000)
	website, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer website.Close()
	go func() {
		for {
			conn, err := website.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				http.ReadRequest(bufio.NewReader(conn))
				conn.Write(answer)
			}()
		}
	}()
	keyPEM, certPEM, err := tls.GenerateCertificate(nil, nil, time.Now, "example.com", time.Now().Add(time.Hour))
	require.NoError(t, err)
	folder := t.TempDir()
	certFile, keyFile := filepath.Join(folder, "cert.pem"), filepath.Join(folder, "key.pem")
	require.NoError(t, os.WriteFile(certFile, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyFile, keyPEM, 0o600))
	block, _ := pem.Decode(certPEM)
	hash := sha256.Sum256(block.Bytes)
	serverTLS := func(more string) string {
		return `, "tls": {"enabled": true, "certificate_path": "` + certFile + `", "key_path": "` + keyFile + `", ` + more + `}`
	}
	clientTLS := func(alpn string) string {
		return `"security": "tls", "tlsSettings": {"serverName": "example.com", "pinnedPeerCertSha256": "` + hex.EncodeToString(hash[:]) + `", "alpn": ["` + alpn + `"]}, `
	}
	for _, testCase := range []struct {
		name, server, client string
	}{
		{"raw", "", `"network": "raw"`},
		{"tls-1.2", serverTLS(`"max_version": "1.2"`), clientTLS("http/1.1") + `"network": "raw"`},
		{"tls-1.3", serverTLS(`"min_version": "1.3"`), clientTLS("http/1.1") + `"network": "raw"`},
		{"xhttp-http1", `, "transport": {"type": "xhttp", "path": "/x"}`, `"network": "xhttp", "xhttpSettings": {"path": "/x"}`},
		{"xhttp-h2", serverTLS(`"alpn": ["h2"]`) + `, "transport": {"type": "xhttp", "path": "/x"}`, clientTLS("h2") + `"network": "xhttp", "xhttpSettings": {"path": "/x"}`},
		{"xhttp-h3", serverTLS(`"alpn": ["h3"]`) + `, "transport": {"type": "xhttp", "path": "/x"}`, clientTLS("h3") + `"network": "xhttp", "xhttpSettings": {"path": "/x"}`},
	} {
		for _, binary := range binaries {
			t.Run(hXrayVersion(t, binary)+"/"+testCase.name, func(t *testing.T) {
				vmessPort, socksPort := hFreeTCPPort(t), hFreeTCPPort(t)
				hStartInteropBox(t, `{
					"log": {"disabled": true},
					"inbounds": [{"type": "vmess", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(vmessPort)+`,
						"users": [{"uuid": "`+hInteropUUID+`"}]`+testCase.server+`}],
					"outbounds": [{"type": "direct"}]
				}`, nil)
				hStartXray(t, binary, `{
					"log": {"loglevel": "warning"},
					"inbounds": [{"listen": "127.0.0.1", "port": `+strconv.Itoa(socksPort)+`, "protocol": "http"}],
					"outbounds": [{"protocol": "vmess", "settings": {"address": "127.0.0.1", "port": `+strconv.Itoa(vmessPort)+`, "id": "`+hInteropUUID+`", "security": "auto"},
						"streamSettings": {`+testCase.client+`}}]
				}`, socksPort)
				for try := range 10 {
					conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(socksPort))
					require.NoError(t, err)
					conn.SetDeadline(time.Now().Add(10 * time.Second))
					reader := bufio.NewReader(conn)
					conn.Write([]byte("CONNECT " + website.Addr().String() + " HTTP/1.1\r\n\r\n"))
					response, err := http.ReadResponse(reader, &http.Request{Method: http.MethodConnect})
					require.NoError(t, err)
					require.Equal(t, http.StatusOK, response.StatusCode)
					conn.Write([]byte("GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"))
					got, err := io.ReadAll(reader)
					conn.Close()
					require.NoError(t, err)
					require.Equal(t, len(answer), len(got), "try %d", try)
				}
			})
		}
	}
}
