//go:build with_quic

package box_test

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/transport/juicity"

	"github.com/stretchr/testify/require"
)

// hJuicityUDPRelay forwards UDP between its clients and target, one upstream socket per client
// address, and counts the datagrams that are not QUIC (underlay) in each direction.
func hJuicityUDPRelay(t *testing.T, target string) (port int, toServer, fromServer *atomic.Int64) {
	t.Helper()
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	targetAddr, err := net.ResolveUDPAddr("udp", target)
	require.NoError(t, err)
	toServer, fromServer = new(atomic.Int64), new(atomic.Int64)
	var access sync.Mutex
	upstreams := make(map[string]*net.UDPConn)
	t.Cleanup(func() {
		listener.Close()
		access.Lock()
		for _, upstream := range upstreams {
			upstream.Close()
		}
		access.Unlock()
	})
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, clientAddr, err := listener.ReadFrom(buffer)
			if err != nil {
				return
			}
			if juicity.IsUnderlayPacket(buffer[:n]) {
				toServer.Add(1)
			}
			access.Lock()
			upstream := upstreams[clientAddr.String()]
			if upstream == nil {
				upstream, err = net.DialUDP("udp", nil, targetAddr)
				if err != nil {
					access.Unlock()
					continue
				}
				upstreams[clientAddr.String()] = upstream
				go func() {
					reply := make([]byte, 65535)
					for {
						n, err := upstream.Read(reply)
						if err != nil {
							return
						}
						if juicity.IsUnderlayPacket(reply[:n]) {
							fromServer.Add(1)
						}
						listener.WriteTo(reply[:n], clientAddr)
					}
				}()
			}
			access.Unlock()
			upstream.Write(buffer[:n])
		}
	}()
	return listener.LocalAddr().(*net.UDPAddr).Port, toServer, fromServer
}

// hStartUDPEchoSkippingNoise is hStartUDPEcho that does not answer the 48-byte datagram the
// reference server forwards undecrypted when an underlay session opens.
func hStartUDPEchoSkippingNoise(t *testing.T) string {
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
			if n == 48 && buffer[0] == 0 && buffer[1] == 0 {
				continue
			}
			echo.WriteTo(buffer[:n], addr)
		}
	}()
	return echo.LocalAddr().String()
}

// Underlay between an inbound and an outbound of one box: UDP to two destinations goes as
// datagrams beside the QUIC connection, the inbound drops the empty datagram that opens a session
// (an echo would answer it), and TCP still goes in streams.
func TestH_JuicityUnderlay(t *testing.T) {
	certPEM, keyPEM := hSelfSignedPEM(t)
	juicityPort := hJuicityFreePort(t)
	relayPort, toServer, fromServer := hJuicityUDPRelay(t, "127.0.0.1:"+strconv.Itoa(juicityPort))
	mixedPort := hFreeTCPPort(t)
	config := hJuicityConfig(certPEM, keyPEM, juicityPort, mixedPort, ``,
		`, "underlay": true, "tls": {"server_name": "example.com", "certificate": [`+hJuicityJSON(certPEM)+`]}`)
	// The outbound goes through the relay.
	config = replaceOnce(t, config, `"server_port": `+strconv.Itoa(juicityPort), `"server_port": `+strconv.Itoa(relayPort))
	hStartInteropBox(t, config, nil)
	hEchoThroughSOCKS(t, mixedPort, hStartEcho(t))
	hUDPEchoThroughSOCKS(t, mixedPort, hStartUDPEcho(t), hStartUDPEcho(t))
	// Two sessions: an opening datagram and four packets each, and four answers each.
	require.Equal(t, int64(10), toServer.Load())
	require.Equal(t, int64(8), fromServer.Load())
}

// Without underlay, UDP stays in QUIC streams.
func TestH_JuicityUnderlayOff(t *testing.T) {
	certPEM, keyPEM := hSelfSignedPEM(t)
	juicityPort := hJuicityFreePort(t)
	relayPort, toServer, fromServer := hJuicityUDPRelay(t, "127.0.0.1:"+strconv.Itoa(juicityPort))
	mixedPort := hFreeTCPPort(t)
	config := hJuicityConfig(certPEM, keyPEM, juicityPort, mixedPort, ``, ``)
	config = replaceOnce(t, config, `"server_port": `+strconv.Itoa(juicityPort), `"server_port": `+strconv.Itoa(relayPort))
	hStartInteropBox(t, config, nil)
	hUDPEchoThroughSOCKS(t, mixedPort, hStartUDPEcho(t))
	require.Zero(t, toServer.Load())
	require.Zero(t, fromServer.Load())
}

func replaceOnce(t *testing.T, value, old, replacement string) string {
	t.Helper()
	require.Equal(t, 1, strings.Count(value, old), "%q in config", old)
	return strings.Replace(value, old, replacement, 1)
}
