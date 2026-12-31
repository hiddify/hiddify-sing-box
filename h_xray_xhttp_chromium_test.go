package box_test

import (
	"bytes"
	gotls "crypto/tls"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing/common/json"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// hFirstRequest is what an XHTTP client sends on a new HTTP/2 connection up to its first request,
// without what is random or its own.
func hFirstRequest(t *testing.T, listener net.Listener) (sent []string) {
	conn, err := listener.Accept()
	require.NoError(t, err)
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	_, err = io.ReadFull(conn, make([]byte, len(http2.ClientPreface)))
	require.NoError(t, err)
	framer := http2.NewFramer(conn, conn)
	framer.ReadMetaHeaders = hpack.NewDecoder(4096, nil)
	require.NoError(t, framer.WriteSettings())
	for {
		frame, err := framer.ReadFrame()
		require.NoError(t, err)
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			frame.ForeachSetting(func(setting http2.Setting) error {
				sent = append(sent, setting.String())
				return nil
			})
		case *http2.WindowUpdateFrame:
			sent = append(sent, "window "+strconv.Itoa(int(frame.Increment)))
		case *http2.MetaHeadersFrame:
			sent = append(sent, "priority "+strconv.Itoa(int(frame.Priority.Weight))+" "+strconv.FormatBool(frame.Priority.Exclusive))
			for _, field := range frame.Fields {
				value := field.Value
				switch field.Name {
				case ":path":
					value = value[:strings.LastIndex(value, "/")]
				case "referer":
					value = strings.TrimRight(value, "X")
					value = value[:strings.LastIndex(value, "/")]
				}
				sent = append(sent, field.Name+": "+value)
			}
			return
		}
	}
}

// The HTTP/2 of an XHTTP client is that of Xray's of the same version, which looks like that of the browser of the TLS fingerprint.
// HIDDIFY_XRAY has to start with a version that has it (from 26.12.31).
func TestH_XrayXHTTPChromium(t *testing.T) {
	binary := hXrayBinaries(t)[0]
	keyPEM, certPEM, err := tls.GenerateCertificate(nil, nil, time.Now, "example.com", time.Now().Add(time.Hour))
	require.NoError(t, err)
	certPath := filepath.Join(t.TempDir(), "cert.pem")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	certJSON, err := json.Marshal(string(certPEM))
	require.NoError(t, err)
	pair, err := gotls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)
	for _, params := range []struct{ name, xray, singBox string }{
		{"default", "", ""},
		{
			"h2Params",
			`, "h2Params": {"MaxReceiveBufferPerStream": 1000000, "MaxReceiveBufferPerConnection": 3000000, "MaxReadFrameSize": 32768}`,
			`, "h2_params": {"max_receive_buffer_per_stream": 1000000, "max_receive_buffer_per_connection": 3000000, "max_read_frame_size": 32768}`,
		},
	} {
		for _, variant := range [][2]string{{"packet-up", "chrome"}, {"stream-one", "chrome"}, {"packet-up", "firefox"}, {"stream-one", "safari"}} {
			mode, fingerprint := variant[0], variant[1]
			t.Run(params.name+"/"+mode+"/"+fingerprint, func(t *testing.T) {
				var listeners [2]net.Listener // one each: a client dials again when its connection ends
				var ports [2]string
				for i := range listeners {
					listener, err := gotls.Listen("tcp", "127.0.0.1:0", &gotls.Config{Certificates: []gotls.Certificate{pair}, NextProtos: []string{"h2"}})
					require.NoError(t, err)
					defer listener.Close()
					listeners[i], ports[i] = listener, strconv.Itoa(listener.Addr().(*net.TCPAddr).Port)
				}
				xrayPort := hFreeTCPPort(t)
				hStartXray(t, binary, `{
					"log": {"loglevel": "warning"},
					"inbounds": [{"listen": "127.0.0.1", "port": `+strconv.Itoa(xrayPort)+`, "protocol": "socks", "settings": {"udp": false}}],
					"outbounds": [{"protocol": "vless", "settings": {"address": "127.0.0.1", "port": `+ports[0]+`,
						"id": "`+hInteropUUID+`", "encryption": "none"},
						"streamSettings": {"network": "xhttp", "xhttpSettings": {"mode": "`+mode+`", "path": "/xh"`+params.xray+`},
							"security": "tls", "tlsSettings": {"serverName": "example.com", "fingerprint": "`+fingerprint+`",
								"certificates": [{"usage": "verify", "certificateFile": "`+certPath+`"}]}}}]
				}`, xrayPort)
				boxPort := hFreeTCPPort(t)
				hStartInteropBox(t, `{
					"log": {"disabled": true},
					"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(boxPort)+`}],
					"outbounds": [{"type": "vless", "server": "127.0.0.1", "server_port": `+ports[1]+`,
						"uuid": "`+hInteropUUID+`", "transport": {"type": "xhttp", "mode": "`+mode+`", "path": "/xh"`+params.singBox+`},
						"tls": {"enabled": true, "server_name": "example.com", "certificate": [`+string(certJSON)+`],
							"utls": {"enabled": true, "fingerprint": "`+fingerprint+`"}}}]
				}`, nil)
				var sent [2][]string
				for i, proxyPort := range []int{xrayPort, boxPort} {
					go func() {
						if conn, err := hDialSOCKS(proxyPort, "127.0.0.1:1"); err == nil {
							defer conn.Close()
							conn.Write(bytes.Repeat([]byte("x"), 100))
							conn.SetReadDeadline(time.Now().Add(5 * time.Second))
							conn.Read(make([]byte, 1))
						}
					}()
					sent[i] = hFirstRequest(t, listeners[i])
				}
				t.Log(strings.Join(sent[1], "\n"))
				require.Equal(t, sent[0], sent[1])
			})
		}
	}
}
