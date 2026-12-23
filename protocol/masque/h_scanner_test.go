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

	got, err := scanner.Scan(context.Background(), false, nil)
	require.NoError(t, err)
	require.Equal(t, "162.159.198.2", got.(*net.UDPAddr).AddrPort().Addr().String())
	for _, addrPort := range probed {
		require.NotEqual(t, excluded.Addr(), addrPort.Addr())
	}
}
