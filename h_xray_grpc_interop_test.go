package box_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/protocol/socks"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"
)

// hGRPCClients are sing-box's two gRPC clients, each as it is and with the receive windows iOS has.
var hGRPCClients = []struct {
	name         string
	lite, memory bool
}{
	{"grpc", false, false},
	{"grpc-memory", false, true},
	{"grpc-lite", true, false},
	{"grpc-lite-memory", true, true},
}

func hStartGRPCClient(t *testing.T, serverPort int, tlsOptions string, lite, memory bool) (mixedPort int) {
	h2window.Enabled = memory
	t.Cleanup(func() { h2window.Enabled = false })
	mixedPort = hFreeTCPPort(t)
	hStartInteropBox(t, `{
		"log": {"disabled": true},
		"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
		"outbounds": [{"type": "vless", "server": "127.0.0.1", "server_port": `+strconv.Itoa(serverPort)+`,
			"uuid": "`+hInteropUUID+`", "transport": {"type": "grpc", "service_name": "TunService"}`+tlsOptions+`}]
	}`, func(options *option.Options) {
		options.Outbounds[0].Options.(*option.VLESSOutboundOptions).Transport.GRPCOptions.ForceLite = lite
	})
	return mixedPort
}

func hStartGRPCXray(t *testing.T, binary string, security string) (port int) {
	port = hFreeTCPPort(t)
	hStartXray(t, binary, `{
		"log": {"loglevel": "warning"},
		"inbounds": [{"listen": "127.0.0.1", "port": `+strconv.Itoa(port)+`, "protocol": "vless",
			"settings": {"clients": [{"id": "`+hInteropUUID+`"}], "decryption": "none"},
			"streamSettings": {"network": "grpc", "grpcSettings": {"serviceName": "TunService"}`+security+`}}],
		"outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}]
	}`, port)
	return port
}

func hDialSOCKS(proxyPort int, address string) (net.Conn, error) {
	client := socks.NewClient(N.SystemDialer, M.ParseSocksaddrHostPort("127.0.0.1", uint16(proxyPort)), socks.Version5, "", "")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return client.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(address))
}

// hEcho sends size bytes to the echo server and checks what comes back.
func hEcho(proxyPort int, address string, size int) error {
	conn, err := hDialSOCKS(proxyPort, address)
	if err != nil {
		return err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(60 * time.Second))
	payload := make([]byte, size)
	rand.New(rand.NewSource(int64(size))).Read(payload)
	go conn.Write(payload)
	reply := make([]byte, size)
	if _, err = io.ReadFull(conn, reply); err != nil {
		return err
	}
	if !bytes.Equal(payload, reply) {
		return io.ErrShortBuffer
	}
	return nil
}

// Both gRPC clients against Xray's server under load: many short connections, large transfers in
// both directions at once, and connections nobody reads beside them, all on one HTTP/2 connection.
func TestH_XrayGRPCLoad(t *testing.T) {
	binaries := hXrayBinaries(t)
	echoAddress := hStartEcho(t)
	keyPEM, certPEM, err := tls.GenerateCertificate(nil, nil, time.Now, "example.com", time.Now().Add(time.Hour))
	require.NoError(t, err)
	directory := t.TempDir()
	certPath, keyPath := filepath.Join(directory, "cert.pem"), filepath.Join(directory, "key.pem")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o600))
	require.NoError(t, os.WriteFile(keyPath, keyPEM, 0o600))
	certJSON, err := json.Marshal(string(certPEM))
	require.NoError(t, err)
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer target.Close()
	privateKey, publicKey := hREALITYKeys(t)
	for _, binary := range binaries {
		version := hXrayVersion(t, binary)
		for _, security := range []struct{ name, server, client string }{
			{"none", "", ""},
			{
				"tls", `, "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": "` + certPath + `", "keyFile": "` + keyPath + `"}]}`,
				`, "tls": {"enabled": true, "server_name": "example.com", "certificate": [` + string(certJSON) + `], "utls": {"enabled": true, "fingerprint": "chrome"}}`,
			},
			{
				"reality", `, "security": "reality", "realitySettings": {"target": "` + target.Listener.Addr().String() + `", "serverNames": ["example.com"], "privateKey": "` + privateKey + `", "shortIds": ["0123abcd"]}`,
				`, "tls": {"enabled": true, "server_name": "example.com", "utls": {"enabled": true, "fingerprint": "chrome"}, "reality": {"enabled": true, "public_key": "` + publicKey + `", "short_id": "0123abcd"}}`,
			},
		} {
			for _, client := range hGRPCClients {
				t.Run(version+"/"+security.name+"/"+client.name, func(t *testing.T) {
					mixedPort := hStartGRPCClient(t, hStartGRPCXray(t, binary, security.server), security.client, client.lite, client.memory)
					for range 5 { // read by nobody
						conn, err := hDialSOCKS(mixedPort, echoAddress)
						require.NoError(t, err)
						defer conn.Close()
						go conn.Write(make([]byte, 16<<20))
					}
					sizes := []int{32 << 20, 32 << 20, 32 << 20}
					for i := range 200 {
						sizes = append(sizes, 1+i*331)
					}
					limit := make(chan struct{}, 32)
					var wait sync.WaitGroup
					for _, size := range sizes {
						limit <- struct{}{}
						wait.Go(func() {
							defer func() { <-limit }()
							if err := hEcho(mixedPort, echoAddress, size); err != nil {
								t.Errorf("%d bytes: %v", size, err)
							}
						})
					}
					wait.Wait()
				})
			}
		}
	}
}

// hRecorder relays to target with a delay each way, and keeps what the client sent on its last
// connection.
type hRecorder struct {
	access sync.Mutex
	sent   *bytes.Buffer
}

func (r *hRecorder) take() []byte {
	r.access.Lock()
	defer r.access.Unlock()
	return bytes.Clone(r.sent.Bytes())
}

func hStartRecorder(t *testing.T, target string, delay time.Duration) (*hRecorder, int) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	recorder := new(hRecorder)
	relay := func(destination, source net.Conn, record *bytes.Buffer) {
		type chunk struct {
			data []byte
			at   time.Time
		}
		queue := make(chan chunk, 1<<16)
		go func() {
			defer close(queue)
			for {
				buffer := make([]byte, 64<<10)
				n, err := source.Read(buffer)
				if n > 0 {
					if record != nil {
						recorder.access.Lock()
						record.Write(buffer[:n])
						recorder.access.Unlock()
					}
					queue <- chunk{buffer[:n], time.Now().Add(delay)}
				}
				if err != nil {
					return
				}
			}
		}()
		for chunk := range queue {
			time.Sleep(time.Until(chunk.at))
			destination.Write(chunk.data)
		}
		destination.Close()
	}
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				client.Close()
				continue
			}
			sent := new(bytes.Buffer)
			recorder.access.Lock()
			recorder.sent = sent
			recorder.access.Unlock()
			go relay(server, client, sent)
			go relay(client, server, nil)
		}
	}()
	return recorder, listener.Addr().(*net.TCPAddr).Port
}

type hWire struct {
	opening  []byte // all up to the end of the first HEADERS
	headers  []string
	frames   map[string]int
	largest  uint32 // initial window asked for
	pingData []string
}

func hReadWire(t *testing.T, sent []byte) (wire hWire) {
	wire.frames = make(map[string]int)
	reader := bytes.NewReader(sent[len(http2.ClientPreface):])
	framer := http2.NewFramer(io.Discard, reader)
	framer.SetMaxReadFrameSize(1<<24 - 1)
	for {
		frame, err := framer.ReadFrame()
		if err != nil {
			return
		}
		name := frame.Header().Type.String()
		if frame.Header().Flags.Has(http2.FlagSettingsAck) && (name == "SETTINGS" || name == "PING") {
			name += " ACK"
		}
		if name == "WINDOW_UPDATE" && frame.Header().StreamID == 0 {
			name += " (connection)"
		}
		wire.frames[name]++
		switch frame := frame.(type) {
		case *http2.SettingsFrame:
			if window, loaded := frame.Value(http2.SettingInitialWindowSize); loaded {
				wire.largest = max(wire.largest, window)
			}
		case *http2.HeadersFrame:
			if wire.opening == nil {
				wire.opening = sent[:len(sent)-reader.Len()]
				_, err = hpack.NewDecoder(4096, func(field hpack.HeaderField) {
					wire.headers = append(wire.headers, field.Name+": "+field.Value)
				}).Write(frame.HeaderBlockFragment())
				require.NoError(t, err)
			}
		case *http2.PingFrame:
			if !frame.IsAck() {
				wire.pingData = append(wire.pingData, strconv.FormatUint(binary.BigEndian.Uint64(frame.Data[:]), 16))
			}
		}
	}
}

// With the receive windows of iOS a gRPC connection looks as it does elsewhere: the same bytes
// open it and the same kinds of frames follow, only the numbers of the windows are smaller.
func TestH_XrayGRPCWire(t *testing.T) {
	binary := hXrayBinaries(t)[0]
	echoAddress := hStartEcho(t)
	recorder, port := hStartRecorder(t, "127.0.0.1:"+strconv.Itoa(hStartGRPCXray(t, binary, "")), 20*time.Millisecond)
	wires := make(map[string]hWire)
	for _, client := range hGRPCClients {
		t.Run(client.name, func(t *testing.T) {
			mixedPort := hStartGRPCClient(t, port, "", client.lite, client.memory)
			require.NoError(t, hEcho(mixedPort, echoAddress, 32<<20))
			wire := hReadWire(t, recorder.take())
			wires[client.name] = wire
			t.Logf("opening %x", wire.opening[len(http2.ClientPreface):])
			t.Log("headers ", wire.headers)
			t.Log("frames ", wire.frames, " largest initial window ", wire.largest, " pings ", len(wire.pingData))
		})
	}
	plain, memory := wires["grpc"], wires["grpc-memory"]
	require.Equal(t, plain.opening, memory.opening)
	for name := range plain.frames {
		require.Contains(t, memory.frames, name)
	}
	for name := range memory.frames {
		require.Contains(t, plain.frames, name)
	}
	require.Equal(t, plain.pingData[0], memory.pingData[0])
	require.LessOrEqual(t, memory.largest, uint32(256<<10))
}
