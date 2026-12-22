package box_test

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type hSkewedClock time.Duration

func (c hSkewedClock) TimeFunc() func() time.Time {
	return func() time.Time { return time.Now().Add(time.Duration(c)) }
}

// hStartNTP is a time server whose time is ahead of this device's by skew. It answers after delay.
func hStartNTP(t *testing.T, skew, delay time.Duration) string {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	go func() {
		request := make([]byte, 128)
		for {
			_, from, err := conn.ReadFrom(request)
			if err != nil {
				return
			}
			time.Sleep(delay)
			now := time.Now().Add(skew - delay/2)
			stamp := uint64(now.Unix()+2208988800)<<32 | uint64(now.Nanosecond())<<32/1e9
			reply := make([]byte, 48)
			reply[0], reply[1] = 4<<3|4, 1
			for _, at := range []int{16, 32, 40} {
				binary.BigEndian.PutUint64(reply[at:], stamp)
			}
			conn.WriteTo(reply, from)
		}
	}()
	return conn.LocalAddr().String()
}

// A device 16 minutes behind and Shadowsocks 2022 over ShadowTLS, which refuses it (hiddify-app#3013):
// the start does not wait for the time server, the proxies work once it has answered, without a
// reload, and at once in the next run, also when it does not answer then.
func TestH_BackgroundClock(t *testing.T) {
	const skew = 16 * time.Minute
	const key = "AQEBAQEBAQEBAQEBAQEBAQ=="
	cover := httptest.NewUnstartedServer(http.NotFoundHandler())
	cover.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	cover.StartTLS()
	defer cover.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer target.Close()
	port := strconv.Itoa(hFreeTCPPort(t))
	start := func(ctx context.Context, config string) (*box.Box, time.Duration) {
		options, err := json.UnmarshalExtendedContext[option.Options](ctx, []byte(config))
		require.NoError(t, err)
		instance, err := box.New(box.Options{Context: ctx, Options: options})
		require.NoError(t, err)
		t.Cleanup(func() { instance.Close() })
		began := time.Now()
		require.NoError(t, instance.Start())
		return instance, time.Since(began)
	}
	start(service.ContextWith[ntp.TimeService](include.Context(context.Background()), hSkewedClock(skew)), `{"log": {"disabled": true}, "inbounds": [
		{"type": "shadowtls", "listen": "127.0.0.1", "listen_port": `+port+`, "version": 3, "users": [{"password": "p"}], "detour": "ss",
			"handshake": {"server": "127.0.0.1", "server_port": `+strconv.Itoa(cover.Listener.Addr().(*net.TCPAddr).Port)+`}},
		{"type": "shadowsocks", "tag": "ss", "listen": "127.0.0.1", "method": "2022-blake3-aes-128-gcm", "password": "`+key+`"}
	]}`)
	silent, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer silent.Close()

	client := func(server, fallback, cache, keepTop string) (*monitoring.OutboundMonitoring, *box.Box) {
		host, serverPort, _ := net.SplitHostPort(server)
		proxies, tags := "", ""
		for i := range 4 {
			n := strconv.Itoa(i)
			tags += `, "proxy` + n + `"`
			proxies += `, {"type": "shadowsocks", "tag": "proxy` + n + `", "lazy": true, "detour": "layer", "server": "127.0.0.1", "server_port": ` + port + `, "method": "2022-blake3-aes-128-gcm", "password": "` + key + `"}`
		}
		ctx := include.Context(context.Background())
		instance, took := start(ctx, `{"log": {"disabled": true},
			"ntp": {"enabled": true, "background": true, "server": "`+host+`", "server_port": `+serverPort+`, "fallback_servers": [`+fallback+`]},
			"experimental": {"cache_file": {"enabled": true, "path": `+strconv.Quote(cache)+`}, "monitoring": {"urls": ["`+target.URL+`"]`+keepTop+`}},
			"outbounds": [{"type": "selector", "tag": "select", "outbounds": [`+tags[2:]+`]}`+proxies+`,
				{"type": "shadowtls", "tag": "layer", "server": "127.0.0.1", "server_port": `+port+`, "version": 3, "password": "p",
					"tls": {"enabled": true, "server_name": "example.com", "insecure": true}}]}`)
		require.Less(t, took, 2*time.Second, "the start waited for the time server")
		return monitoring.Get(ctx), instance
	}
	delays := func(monitor *monitoring.OutboundMonitoring) (answered, failed int) {
		for tag, history := range monitor.OutboundsHistory("") {
			if tag == "layer" || tag == "select" || history == nil || history.Delay == 0 {
				continue
			}
			if history.Delay < monitoring.TimeoutDelay {
				answered++
			} else {
				failed++
			}
		}
		return
	}
	for name, keepTop := range map[string]string{"all": "", "keep top": `, "keep_top": {"count": 2, "batch": 2}`} {
		t.Run(name, func(t *testing.T) {
			cache := filepath.Join(t.TempDir(), "cache.db")
			monitor, _ := client(hStartNTP(t, skew, 4500*time.Millisecond), "", cache, keepTop)
			require.Eventually(t, func() bool { _, failed := delays(monitor); return failed > 0 }, 4400*time.Millisecond, 10*time.Millisecond, "refused with the wrong time")
			require.Eventually(t, func() bool { answered, _ := delays(monitor); return answered >= 2 }, 10*time.Second, 50*time.Millisecond, "not tested again with the right time")
		})
	}
	t.Run("next run", func(t *testing.T) {
		cache := filepath.Join(t.TempDir(), "cache.db")
		first, instance := client(hStartNTP(t, skew, 0), "", cache, "")
		require.Eventually(t, func() bool { answered, _ := delays(first); return answered == 4 }, 10*time.Second, 50*time.Millisecond)
		require.NoError(t, instance.Close())
		second, _ := client(silent.LocalAddr().String(), "", cache, "")
		require.Eventually(t, func() bool { answered, _ := delays(second); return answered == 4 }, 10*time.Second, 50*time.Millisecond)
	})
	t.Run("fallback", func(t *testing.T) {
		monitor, _ := client(silent.LocalAddr().String(), `"`+hStartNTP(t, skew, 0)+`"`, filepath.Join(t.TempDir(), "cache.db"), "")
		require.Eventually(t, func() bool { answered, _ := delays(monitor); return answered == 4 }, 15*time.Second, 50*time.Millisecond)
	})
}
