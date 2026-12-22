package box_test

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/include"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

const hSpreadPayload = 1 << 20

// The other end of TestH_SpreadLive: it tells each connection the address it came from, then sends
// hSpreadPayload. Runs until it is killed, on HIDDIFY_SPREAD_LISTEN.
func TestH_SpreadLiveServer(t *testing.T) {
	listen := os.Getenv("HIDDIFY_SPREAD_LISTEN")
	if listen == "" {
		t.Skip("HIDDIFY_SPREAD_LISTEN is not set")
	}
	listener, err := net.Listen("tcp", listen)
	require.NoError(t, err)
	for {
		conn, err := listener.Accept()
		require.NoError(t, err)
		go func() {
			defer conn.Close()
			if _, err := io.ReadFull(conn, make([]byte, 1)); err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
			conn.Write([]byte(host + strings.Repeat(" ", 64-len(host))))
			conn.Write(make([]byte, hSpreadPayload))
		}()
	}
}

// On a machine with two internet links (or two network namespaces joined by two veth pairs, see
// docs/hiddify/features/network-spread.en.md): HIDDIFY_SPREAD_SERVER is TestH_SpreadLiveServer's
// address, HIDDIFY_SPREAD_LINKS how many links should carry connections (2 by default).
func TestH_SpreadLive(t *testing.T) {
	server := os.Getenv("HIDDIFY_SPREAD_SERVER")
	if server == "" {
		t.Skip("HIDDIFY_SPREAD_SERVER is not set")
	}
	links := 2
	if os.Getenv("HIDDIFY_SPREAD_LINKS") == "1" {
		links = 1
	}
	run := func(strategy C.NetworkStrategy) (map[string]int, time.Duration, time.Duration) {
		instance, err := box.New(box.Options{
			Context: include.Context(context.Background()),
			Options: option.Options{
				Log:       &option.LogOptions{Disabled: true},
				Outbounds: []option.Outbound{{Type: C.TypeDirect, Tag: "direct", Options: &option.DirectOutboundOptions{}}},
				Route: &option.RouteOptions{
					AutoDetectInterface:    true,
					DefaultNetworkStrategy: (*option.NetworkStrategy)(&strategy),
				},
			},
		})
		require.NoError(t, err)
		defer instance.Close()
		require.NoError(t, instance.Start())
		outbound, _ := instance.Outbound().Outbound("direct")
		var (
			group   sync.WaitGroup
			access  sync.Mutex
			sources = make(map[string]int)
			slowest time.Duration
		)
		start := time.Now()
		for range 12 {
			group.Go(func() {
				dialStart := time.Now()
				conn, err := outbound.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr(server))
				if !assertNoError(t, err) {
					return
				}
				dialed := time.Since(dialStart)
				defer conn.Close()
				conn.Write([]byte{1})
				source := make([]byte, 64)
				_, err = io.ReadFull(conn, source)
				assertNoError(t, err)
				_, err = io.CopyN(io.Discard, conn, hSpreadPayload)
				assertNoError(t, err)
				access.Lock()
				sources[strings.TrimSpace(string(source))]++
				slowest = max(slowest, dialed)
				access.Unlock()
			})
		}
		group.Wait()
		return sources, time.Since(start), slowest
	}
	sources, elapsed, slowest := run(C.NetworkStrategyDefault)
	t.Log("default: ", sources, " in ", elapsed, ", slowest dial ", slowest)
	require.Len(t, sources, 1)
	sources, elapsed, slowest = run(C.NetworkStrategySpread)
	t.Log("spread: ", sources, " in ", elapsed, ", slowest dial ", slowest)
	require.Len(t, sources, links)
}

func assertNoError(t *testing.T, err error) bool {
	if err != nil {
		t.Error(err)
	}
	return err == nil
}
