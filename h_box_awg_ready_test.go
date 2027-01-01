package box_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/include"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// hAwgRelay forwards UDP between one client and the server, and drops everything for the first
// drop: the client's first handshake is lost.
func hAwgRelay(t *testing.T, serverPort uint16, drop time.Duration) uint16 {
	t.Helper()
	front, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	back, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(serverPort)})
	require.NoError(t, err)
	t.Cleanup(func() { front.Close(); back.Close() })
	started := time.Now()
	var (
		access sync.Mutex
		client *net.UDPAddr
	)
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, from, readErr := front.ReadFromUDP(buffer)
			if readErr != nil {
				return
			}
			if time.Since(started) < drop {
				continue
			}
			access.Lock()
			client = from
			access.Unlock()
			back.Write(buffer[:n])
		}
	}()
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, readErr := back.Read(buffer)
			if readErr != nil {
				if front.SetReadDeadline(time.Time{}) != nil {
					return
				}
				time.Sleep(10 * time.Millisecond) // the server's port refused
				continue
			}
			access.Lock()
			to := client
			access.Unlock()
			if to != nil {
				front.WriteToUDP(buffer[:n], to)
			}
		}
	}()
	return uint16(front.LocalAddr().(*net.UDPAddr).Port)
}

// hAwgFirstPing starts a WireGuard server and an AmneziaWG client of it, whose only proxy it is, and
// returns how long after the client's start its test answered.
func hAwgFirstPing(t *testing.T, peer string, drop time.Duration, limit time.Duration) time.Duration {
	t.Helper()
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(web.Close)
	_, webPort, err := net.SplitHostPort(web.Listener.Addr().String())
	require.NoError(t, err)
	serverKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	clientKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	packetConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	require.NoError(t, err)
	serverPort := uint16(packetConn.LocalAddr().(*net.UDPAddr).Port)
	require.NoError(t, packetConn.Close())
	const junk = `"awg": {"jc": 4, "jmin": 40, "jmax": 70}` // a plain WireGuard server drops junk packets
	var clientContext context.Context
	start := func(config string) *box.Box {
		ctx := include.Context(context.Background())
		clientContext = ctx
		instance, newErr := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, config)})
		require.NoError(t, newErr)
		t.Cleanup(func() { instance.Close() })
		require.NoError(t, instance.Start())
		return instance
	}
	start(`{
	"log": {"level": "error"},
	"endpoints": [{"type": "wireguard", "tag": "server", "address": ["10.79.0.1/32"], "private_key": "` + serverKey.String() + `",
		"listen_port": ` + strconv.Itoa(int(serverPort)) + `,
		"peers": [{"public_key": "` + clientKey.PublicKey().String() + `", "allowed_ips": ["10.79.0.2/32"]}]}],
	"outbounds": [{"type": "direct", "tag": "direct"}],
	"experimental": {"monitoring": {"urls": ["` + web.URL + `"], "ipinfo_url": "` + web.URL + `"}}
}`)
	relayPort := hAwgRelay(t, serverPort, drop)
	started := time.Now()
	client := start(`{
	"log": {"level": "error"},
	"dns": {"servers": [{"type": "hosts", "tag": "hosts", "predefined": {"awg.example": ["127.0.0.1"], "two.example": ["127.0.0.2", "127.0.0.1"]}}]},
	"endpoints": [{"type": "awg", "tag": "proxy", "address": ["10.79.0.2/32"], "private_key": "` + clientKey.String() + `", ` + junk + `,
		"peers": [{"address": "` + peer + `", "port": ` + strconv.Itoa(int(relayPort)) + `, "public_key": "` + serverKey.PublicKey().String() + `", "allowed_ips": ["0.0.0.0/0"]}]}],
	"outbounds": [{"type": "direct", "tag": "direct"}],
	"route": {"final": "proxy", "default_domain_resolver": "hosts"},
	"experimental": {"monitoring": {"urls": ["http://10.79.0.1:` + webPort + `/"], "ipinfo_url": "http://10.79.0.1:` + webPort + `/ip", "interval": "10m"}}
}`)
	monitor := monitoring.Get(clientContext)
	require.NotNil(t, monitor)
	require.Eventually(t, func() bool {
		history := monitor.OutboundsHistory("")["proxy"]
		return history != nil && history.Delay > 0 && history.Delay < monitoring.TimeoutDelay && !history.IsFromCache
	}, limit, 20*time.Millisecond, "no ping")
	endpoint, _ := client.Outbound().Outbound("proxy")
	require.True(t, adapter.IsReady(endpoint))
	return time.Since(started)
}

// hiddify-app#3039: an AmneziaWG proxy was not tested for 10 seconds after each start, however fast
// its server answered, so the app stayed at "connecting".
func TestH_AwgIsTestedOnceConnected(t *testing.T) {
	for _, peer := range []string{"127.0.0.1", "awg.example"} {
		t.Run(peer, func(t *testing.T) {
			elapsed := hAwgFirstPing(t, peer, 0, 20*time.Second)
			t.Log("first ping after ", elapsed)
			require.Less(t, elapsed, 3*time.Second)
		})
	}
}

// A first handshake that is lost goes again after 2 seconds, not after WireGuard's 5.
func TestH_AwgLostHandshakeGoesAgainSoon(t *testing.T) {
	elapsed := hAwgFirstPing(t, "127.0.0.1", time.Second, 20*time.Second)
	t.Log("first ping after ", elapsed)
	require.Less(t, elapsed, 4*time.Second)
}

// A domain whose first address does not answer: the next one is tried after 5 seconds, not 15 to 20.
func TestH_AwgDeadFirstAddress(t *testing.T) {
	elapsed := hAwgFirstPing(t, "two.example", 0, 40*time.Second)
	t.Log("first ping after ", elapsed)
	require.Less(t, elapsed, 10*time.Second)
}

// A first handshake that comes after the first test failed is tested at once, not at the next
// regular test, 10 minutes later.
func TestH_AwgLateHandshakeIsTested(t *testing.T) {
	elapsed := hAwgFirstPing(t, "127.0.0.1", 17*time.Second, 45*time.Second)
	t.Log("first ping after ", elapsed)
}
