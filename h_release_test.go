package box_test

import (
	"context"
	"net"
	"runtime"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/protocol/socks"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

const hReleaseConfig = `{
	` + hQuiet + `,
	"dns": {"servers": [{"type": "udp", "tag": "remote", "server": "127.0.0.1", "server_port": 1, "detour": "select"}]},
	"outbounds": [
		{"type": "selector", "tag": "select", "outbounds": ["p1", "p2"]},
		{"type": "socks", "tag": "p1", "server": "127.0.0.1", "server_port": 1},
		{"type": "socks", "tag": "p2", "lazy": true, "server": "127.0.0.1", "server_port": 1}
	],
	"route": {"final": "select"}
}`

//go:noinline
func hCollectedSocks(t *testing.T, instance *box.Box) func() bool {
	t.Helper()
	return hWeak(hOutbound(t, instance, "p1").(*socks.Outbound))
}

// What still refers to a closed box (a timer that is to come, a connection of a library) does not keep
// its proxies in memory, and finds none when it asks for one.
func TestH_ClosedBoxLetsGoOfItsProxies(t *testing.T) {
	instance, ctx, options, err := hNewBox(t, hReleaseConfig)
	require.NoError(t, err)
	require.NoError(t, instance.Start())
	collected := hCollectedSocks(t, instance)
	require.NoError(t, instance.Close())

	require.Eventually(t, func() bool {
		runtime.GC()
		return collected()
	}, 10*time.Second, 20*time.Millisecond, "the proxy is still in memory")

	manager := service.FromContext[adapter.OutboundManager](ctx)
	_, loaded := manager.Outbound("p1")
	require.False(t, loaded)
	require.Empty(t, manager.Outbounds())
	_, err = manager.Default().DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:1"))
	require.ErrorIs(t, err, net.ErrClosed)
	_, err = manager.Default().ListenPacket(context.Background(), M.ParseSocksaddr("127.0.0.1:1"))
	require.ErrorIs(t, err, net.ErrClosed)

	servers := service.FromContext[adapter.DNSTransportManager](ctx)
	_, loaded = servers.Transport("remote")
	require.False(t, loaded)
	require.Empty(t, servers.Transports())
	require.Nil(t, servers.FakeIP())
	_, err = servers.Default().Exchange(context.Background(), new(dns.Msg))
	require.ErrorIs(t, err, net.ErrClosed)
	servers.Default().ExchangeAsync(context.Background(), new(dns.Msg), func(_ *dns.Msg, err error) {
		require.ErrorIs(t, err, net.ErrClosed)
	})
	servers.Default().Reset()

	monitor := monitoring.Get(ctx)
	require.Nil(t, monitor.OutboundHistory("p1"))
	require.Nil(t, service.PtrFromContext[urltest.HistoryStorage](ctx).LoadURLTestHistory("p1"))
	monitor.TestCarrying("p1")
	monitor.ObserveDial("p1", "example.com:443", net.ErrClosed)
	monitor.ObserveIPv6("p1", true)
	monitor.ClockChanged()
	monitor.SetKeepTop(&option.KeepTopOptions{Count: 1})
	require.False(t, monitor.KeepTopSearching())

	require.ErrorIs(t, instance.HotReload(context.Background(), &options), net.ErrClosed)
	instance.Close() // again
	runtime.KeepAlive(instance)
}

// A box that never started closes too.
func TestH_CloseBeforeStart(t *testing.T) {
	instance, _, _, err := hNewBox(t, hReleaseConfig)
	require.NoError(t, err)
	require.NoError(t, instance.Close())
}

// Closing while a hot reload runs and others look proxies up. Run with -race.
func TestH_CloseWhileInUse(t *testing.T) {
	for range 10 {
		instance, ctx, _, err := hNewBox(t, hReleaseConfig)
		require.NoError(t, err)
		require.NoError(t, instance.Start())
		manager := service.FromContext[adapter.OutboundManager](ctx)
		monitor := monitoring.Get(ctx)
		changed := hParseOptions(t, ctx, `{
			`+hQuiet+`,
			"dns": {"servers": [{"type": "udp", "tag": "remote", "server": "127.0.0.1", "server_port": 2, "detour": "select"}]},
			"outbounds": [
				{"type": "selector", "tag": "select", "outbounds": ["p1", "p3"]},
				{"type": "socks", "tag": "p1", "server": "127.0.0.1", "server_port": 2},
				{"type": "socks", "tag": "p3", "lazy": true, "server": "127.0.0.1", "server_port": 1}
			],
			"route": {"final": "select"}
		}`)
		var wait sync.WaitGroup
		wait.Go(func() { _ = instance.HotReload(context.Background(), &changed) })
		wait.Go(func() {
			for range 200 {
				manager.Outbound("p1")
				_ = manager.Default().Tag()
				monitor.OutboundHistory("p1")
				monitor.TestCarrying("p1")
			}
		})
		wait.Go(func() { instance.Close() })
		wait.Wait()
		require.Empty(t, manager.Outbounds())
	}
}
