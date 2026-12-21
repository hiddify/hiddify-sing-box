package box_test

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// A hot reload that adds a process rule creates the process searcher while connections are routed.
// The router set the searcher and then its cache: a connection that came between found the searcher
// and used the cache that was not there yet, and the core crashed. The searcher and its cache are
// published together now (run with -race: it reported the unguarded writes on every run).
func TestH_HotReloadCreatesTheProcessSearcherWhileRouting(t *testing.T) {
	config := func(rules string) string {
		return `{
			` + hQuiet + `,
			"outbounds": [{"type": "direct", "tag": "a"}, {"type": "block", "tag": "blocked"}],
			"route": {"rules": [` + rules + `], "final": "blocked"}
		}`
	}
	for range 5 {
		instance, ctx, _, err := hNewBox(t, config(""))
		require.NoError(t, err)
		require.NoError(t, instance.Start())
		router := instance.Router()
		require.False(t, router.NeedFindProcess())

		var stop atomic.Bool
		var routing sync.WaitGroup
		for range 4 {
			routing.Add(1)
			go func() {
				defer routing.Done()
				for !stop.Load() {
					conn, peer := net.Pipe()
					done := make(chan struct{})
					router.RouteConnectionEx(context.Background(), conn, adapter.InboundContext{
						Inbound:     "test",
						Network:     "tcp",
						Source:      M.SocksaddrFromNetIP(netip.MustParseAddrPort("127.0.0.1:40000")),
						Destination: M.SocksaddrFromNetIP(netip.MustParseAddrPort("127.0.0.1:9")),
					}, func(error) { close(done) })
					<-done
					peer.Close()
				}
			}()
		}
		hReload(t, instance, ctx, config(`{"process_name": "curl", "outbound": "a"}`))
		require.True(t, router.NeedFindProcess())
		stop.Store(true)
		routing.Wait()
		require.NoError(t, instance.Close())
	}
}
