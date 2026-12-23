package masque

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/edgescan"
	"github.com/sagernet/sing-box/hiddify/warpscan"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func hScannerWith(t *testing.T, scanner *option.WARPScannerOptions, probe warpscan.Probe) *masqueScanner {
	store := edgescan.OpenStore(nil, t.Name())
	return &masqueScanner{
		ctx: context.Background(), logger: log.NewNOPFactory().Logger(), store: store,
		book: store.Book(edgescan.KindWARPMASQUE), status: &warpscan.Status{},
		options:   option.MASQUEOutboundOptions{Scanner: scanner},
		probes:    map[bool]warpscan.Probe{false: probe, true: probe},
		network:   warpscan.NetworkInfo{Name: "wifi/IR", IPv4: true},
		searching: map[bool]bool{}, found: map[bool]net.Addr{}, lastTried: map[bool]bool{},
	}
}

// The MASQUE scan takes the stealth mode: the HTTP/3 endpoints are probed on the alternative
// HTTPS ports first, three at most at once and apart, and the first answer ends it.
func TestH_MASQUEScanStealth(t *testing.T) {
	var (
		access sync.Mutex
		ports  []uint16
		starts []time.Time
	)
	probe := func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
		access.Lock()
		defer access.Unlock()
		ports = append(ports, addrPort.Port())
		starts = append(starts, time.Now())
		if len(ports) == 5 {
			return time.Millisecond, nil
		}
		return 0, errors.New("no answer")
	}
	scanner := hScannerWith(t, &option.WARPScannerOptions{Enabled: true, Mode: option.WARPScanModeStealth}, probe)
	results, _, err := scanner.scanRound(context.Background(), false, nil, false)
	require.NoError(t, err)
	require.Len(t, results, 1, "enough 1")
	require.Equal(t, []uint16{4443, 4443, 8095, 8095}, ports[:4], "the two HTTP/3 gateways on 4443, then on 8095")
	for i := 1; i < len(starts); i++ {
		require.GreaterOrEqual(t, starts[i].Sub(starts[i-1]), 150*time.Millisecond)
	}
}

// exclude_addresses: the scan and the last way leave the excluded gateway alone.
func TestH_MASQUEExcludeAddresses(t *testing.T) {
	excluded := netip.MustParseAddrPort("162.159.198.1:443")
	var probed []netip.AddrPort
	probe := func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
		probed = append(probed, addrPort)
		return time.Millisecond, nil
	}
	options := &option.WARPScannerOptions{Enabled: true, Concurrency: 1, ExcludeAddresses: []option.WARPScanExclude{"162.159.198.1"}}
	scanner := hScannerWith(t, options, probe)
	scanner.OnConnected(endpointAddr(excluded, false), false, 10*time.Millisecond)
	require.Nil(t, scanner.tryLastWay(false, nil), "an excluded last way is not taken")
	require.Empty(t, probed)

	got, err := scanner.Scan(false, nil)
	require.NoError(t, err)
	require.Equal(t, "162.159.198.2", got.(*net.UDPAddr).AddrPort().Addr().String())
	for _, addrPort := range probed {
		require.NotEqual(t, excluded.Addr(), addrPort.Addr())
	}
}

// Every HTTP/3 probe goes to the same two gateways, so by default few run at once; HTTP/2 has a
// whole range, and concurrency is still the user's to set.
func TestH_MASQUEScanConcurrency(t *testing.T) {
	most := func(http2 bool, concurrency int) int {
		var (
			access       sync.Mutex
			running, max int
		)
		probe := func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
			access.Lock()
			running++
			if running > max {
				max = running
			}
			access.Unlock()
			time.Sleep(30 * time.Millisecond)
			access.Lock()
			running--
			access.Unlock()
			return 0, errors.New("no answer")
		}
		scanner := hScannerWith(t, &option.WARPScannerOptions{Enabled: true, Concurrency: concurrency}, probe)
		_, _, err := scanner.scanRound(context.Background(), http2, nil, false)
		require.Error(t, err)
		return max
	}
	require.LessOrEqual(t, most(false, 0), http3Concurrency)
	require.Greater(t, most(true, 0), http3Concurrency)
	require.Greater(t, most(false, 12), http3Concurrency)
}

// The tunnels of a profile that start together, or lose their endpoint together, share one round:
// each on its own, they probe the same gateways many times over.
func TestH_MASQUEScanShared(t *testing.T) {
	const tunnels = 8
	var (
		access sync.Mutex
		probed = map[netip.AddrPort]int{}
	)
	probe := func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
		access.Lock()
		probed[addrPort]++
		access.Unlock()
		time.Sleep(50 * time.Millisecond)
		return time.Millisecond, nil
	}
	store := edgescan.OpenStore(nil, t.Name())
	var scanners []*masqueScanner
	for range tunnels {
		scanner := hScannerWith(t, &option.WARPScannerOptions{Enabled: true}, probe)
		scanner.store, scanner.book = store, store.Book(edgescan.KindWARPMASQUE)
		scanners = append(scanners, scanner)
	}
	together := func(scan func(scanner *masqueScanner) net.Addr) {
		clear(probed)
		var wait sync.WaitGroup
		for _, scanner := range scanners {
			wait.Add(1)
			go func() {
				defer wait.Done()
				require.NotNil(t, scan(scanner))
			}()
		}
		wait.Wait()
		for addrPort, times := range probed {
			require.Equal(t, 1, times, addrPort)
		}
	}
	together(func(scanner *masqueScanner) net.Addr {
		endpoint, err := scanner.Scan(false, nil)
		require.NoError(t, err)
		return endpoint
	})
	failed := endpointAddr(netip.MustParseAddrPort("162.159.198.1:443"), false)
	together(func(scanner *masqueScanner) net.Addr {
		next := scanner.NextEndpoint(failed, false)
		require.NotEqual(t, failed.String(), next.String())
		return next
	})
}
