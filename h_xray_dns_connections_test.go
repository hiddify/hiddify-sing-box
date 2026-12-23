package box_test

import (
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// hCountingLink relays to a server with a round trip added, and counts the connections open at once.
type hCountingLink struct {
	port   int
	access sync.Mutex
	open   int
	peak   int
}

func (l *hCountingLink) add(n int) {
	l.access.Lock()
	defer l.access.Unlock()
	l.open += n
	l.peak = max(l.peak, l.open)
}

func (l *hCountingLink) resetPeak() {
	l.access.Lock()
	defer l.access.Unlock()
	l.peak = l.open
}

func (l *hCountingLink) highest() int {
	l.access.Lock()
	defer l.access.Unlock()
	return l.peak
}

func hStartCountingLink(t *testing.T, server string, roundTrip time.Duration) *hCountingLink {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	link := &hCountingLink{port: listener.Addr().(*net.TCPAddr).Port}
	relay := func(destination, source net.Conn) {
		type chunk struct {
			data []byte
			at   time.Time
		}
		chunks := make(chan chunk, 1024)
		go func() {
			for c := range chunks {
				time.Sleep(time.Until(c.at))
				destination.Write(c.data)
			}
			destination.Close()
		}()
		defer close(chunks)
		for {
			data := make([]byte, 32*1024)
			n, err := source.Read(data)
			if n > 0 {
				chunks <- chunk{data[:n], time.Now().Add(roundTrip / 2)}
			}
			if err != nil {
				return
			}
		}
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			link.add(1)
			go func() {
				defer link.add(-1)
				defer conn.Close()
				time.Sleep(roundTrip) // the TCP handshake's
				serverConn, err := net.Dial("tcp", server)
				if err != nil {
					return
				}
				defer serverConn.Close()
				go relay(conn, serverConn)
				relay(serverConn, conn)
			}()
		}
	}()
	return link
}

func hStartDNS(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := &mDNS.Server{Listener: listener, Handler: mDNS.HandlerFunc(func(writer mDNS.ResponseWriter, request *mDNS.Msg) {
		response := new(mDNS.Msg).SetReply(request)
		response.Answer = []mDNS.RR{&mDNS.A{Hdr: mDNS.RR_Header{Name: request.Question[0].Name, Rrtype: mDNS.TypeA, Class: mDNS.ClassINET, Ttl: 60}, A: net.IPv4(5, 5, 5, 5)}}
		writer.WriteMsg(response)
	})}
	go server.ActivateAndServe()
	t.Cleanup(func() { server.Shutdown() })
	return listener.Addr().(*net.TCPAddr).Port
}

func hVisionOutbound(port int, publicKey string) string {
	return `{"type": "vless", "tag": "proxy", "flow": "xtls-rprx-vision", "packet_encoding": "xudp", "server": "127.0.0.1", "server_port": ` + strconv.Itoa(port) + `,
		"uuid": "` + hInteropUUID + `", "tls": {"enabled": true, "server_name": "example.com",
			"utls": {"enabled": true, "fingerprint": "firefox"},
			"reality": {"enabled": true, "public_key": "` + publicKey + `", "short_id": "0123abcd", "key_share": "auto"}}}`
}

// Lookups through a VLESS Vision REALITY server far away open one connection each, as with Xray's
// client. The DNS group and the probe for connection reuse opened up to three times as many, and
// some networks block a client that has a few open at once (hiddify-app #3041).
func TestH_XrayDNSConnections(t *testing.T) {
	const lookups = 3
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer target.Close()
	dnsPort := strconv.Itoa(hStartDNS(t))
	for _, binary := range hXrayBinaries(t) {
		t.Run(hXrayVersion(t, binary), func(t *testing.T) {
			privateKey, publicKey := hREALITYKeys(t)
			xrayPort := hFreeTCPPort(t)
			hStartXray(t, binary, `{
				"log": {"loglevel": "warning"},
				"inbounds": [{"listen": "127.0.0.1", "port": `+strconv.Itoa(xrayPort)+`, "protocol": "vless",
					"settings": {"clients": [{"id": "`+hInteropUUID+`", "flow": "xtls-rprx-vision"}], "decryption": "none"},
					"streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
						"target": "`+target.Listener.Addr().String()+`", "serverNames": ["example.com"],
						"privateKey": "`+privateKey+`", "shortIds": ["0123abcd"]}}}],
				"outbounds": [{"protocol": "freedom", "settings": {"finalRules": [{"action": "allow", "ip": ["127.0.0.0/8"]}]}}]
			}`, xrayPort)
			link := hStartCountingLink(t, "127.0.0.1:"+strconv.Itoa(xrayPort), 240*time.Millisecond)
			listenPort := hFreeTCPPort(t)
			hStartInteropBox(t, `{
				"log": {"disabled": true},
				"dns": {"servers": [
					{"type": "tcp", "tag": "a", "server": "127.0.0.1", "server_port": `+dnsPort+`, "detour": "proxy"},
					{"type": "tcp", "tag": "b", "server": "127.0.0.1", "server_port": `+dnsPort+`, "detour": "proxy"},
					{"type": "tcp", "tag": "c", "server": "127.0.0.1", "server_port": `+dnsPort+`, "detour": "proxy"},
					{"type": "group", "tag": "group", "mode": "sequential", "servers": ["a", "b", "c"]}], "final": "group"},
				"inbounds": [{"type": "direct", "tag": "dns-in", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(listenPort)+`}],
				"route": {"rules": [{"inbound": "dns-in", "action": "hijack-dns"}], "default_domain_resolver": "group", "final": "proxy"},
				"experimental": {"monitoring": {"urls": ["http://`+target.Listener.Addr().String()+`"]}},
				"outbounds": [`+hVisionOutbound(link.port, publicKey)+`]
			}`, nil)
			// the first test of the proxy is over
			require.Eventually(t, func() bool { link.access.Lock(); defer link.access.Unlock(); return link.open == 0 && link.peak > 0 }, 20*time.Second, 50*time.Millisecond)
			time.Sleep(time.Second)
			link.resetPeak()
			var group sync.WaitGroup
			for index := range lookups {
				group.Go(func() {
					client := mDNS.Client{Timeout: 8 * time.Second}
					response, _, err := client.Exchange(new(mDNS.Msg).SetQuestion("host"+strconv.Itoa(index)+".example.com.", mDNS.TypeA), "127.0.0.1:"+strconv.Itoa(listenPort))
					if err != nil || len(response.Answer) != 1 {
						t.Errorf("lookup %d: %v %v", index, err, response)
					}
				})
			}
			group.Wait()
			time.Sleep(time.Second)
			require.LessOrEqual(t, link.highest(), lookups)
		})
	}
}

// hClientHelloCipherSuites returns the cipher suites of the ClientHello sent to it.
func hClientHelloCipherSuites(t *testing.T, start func(port int) (proxyPort int)) []uint16 {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	proxyPort := start(listener.Addr().(*net.TCPAddr).Port)
	client, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(proxyPort))
	require.NoError(t, err)
	defer client.Close()
	client.Write([]byte{5, 1, 0})
	_, err = io.ReadFull(client, make([]byte, 2))
	require.NoError(t, err)
	client.Write([]byte{5, 1, 0, 1, 5, 5, 5, 5, 0, 80})
	time.AfterFunc(200*time.Millisecond, func() { client.Write([]byte("GET / HTTP/1.1\r\n\r\n")) })
	listener.(*net.TCPListener).SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := listener.Accept()
	require.NoError(t, err)
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	header := make([]byte, 5)
	_, err = io.ReadFull(conn, header)
	require.NoError(t, err)
	hello := make([]byte, binary.BigEndian.Uint16(header[3:]))
	_, err = io.ReadFull(conn, hello)
	require.NoError(t, err)
	hello = hello[4+2+32:]          // type and length, version, random
	hello = hello[1+int(hello[0]):] // session id
	var suites []uint16
	for index := range int(binary.BigEndian.Uint16(hello)) / 2 {
		suites = append(suites, binary.BigEndian.Uint16(hello[2+2*index:]))
	}
	return suites
}

// The firefox ClientHello over REALITY offers the cipher suites in the order Xray's does, which is
// Firefox's (hiddify-app #3041).
func TestH_XrayREALITYFirefoxCipherSuites(t *testing.T) {
	_, publicKey := hREALITYKeys(t)
	ours := hClientHelloCipherSuites(t, func(port int) int {
		mixedPort := hFreeTCPPort(t)
		hStartInteropBox(t, `{"log": {"disabled": true},
			"inbounds": [{"type": "mixed", "listen": "127.0.0.1", "listen_port": `+strconv.Itoa(mixedPort)+`}],
			"outbounds": [`+hVisionOutbound(port, publicKey)+`]}`, nil)
		return mixedPort
	})
	for _, binary := range hXrayBinaries(t) {
		t.Run(hXrayVersion(t, binary), func(t *testing.T) {
			xrays := hClientHelloCipherSuites(t, func(port int) int {
				socksPort := hFreeTCPPort(t)
				hStartXray(t, binary, `{"log": {"loglevel": "warning"},
					"inbounds": [{"listen": "127.0.0.1", "port": `+strconv.Itoa(socksPort)+`, "protocol": "socks"}],
					"outbounds": [{"protocol": "vless", "settings": {"address": "127.0.0.1", "port": `+strconv.Itoa(port)+`,
							"id": "`+hInteropUUID+`", "encryption": "none", "flow": "xtls-rprx-vision"},
						"streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
							"fingerprint": "firefox", "serverName": "example.com", "publicKey": "`+publicKey+`", "shortId": "0123abcd"}}}]}`, socksPort)
				return socksPort
			})
			require.Equal(t, xrays, ours)
		})
	}
}
