package warp

import (
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/edgescan"
	"github.com/sagernet/sing-box/hiddify/warpscan"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// A last way on an address the scanner now excludes is not taken.
func TestH_WARPLastWayExcluded(t *testing.T) {
	cache := &hFakeCacheFile{store: map[string]*adapter.SavedBinary{}}
	ep := hNewWARP(t, service.ContextWith[adapter.CacheFile](hTestContext(t), cache), option.WARPEndpointOptions{
		WARPConfig: hWARPConfig(t, hWARPConfigJSON),
		Scanner:    &option.WARPScannerOptions{Enabled: true},
	})
	endpoint := netip.MustParseAddrPort("162.159.192.7:2408")
	store := ep.scanStore()
	failover := &warpFailover{config: ep.options.WARPConfig, store: store, book: store.Book(edgescan.KindWARP), logger: hLogger(), probes: map[string]warpscan.Probe{}}
	failover.network = warpscan.NetworkInfo{Name: "wifi/IR"}
	failover.current = endpoint
	ep.rememberWay(failover)
	_, found := ep.lastWay(modeWireGuard)
	require.True(t, found)
	ep.options.Scanner.ExcludeAddresses = badoption.Listable[option.WARPScanExclude]{"162.159.192.7"}
	_, found = ep.lastWay(modeWireGuard)
	require.False(t, found, "an excluded address is no way")
}

// A scanner block the scanner cannot run fails the config at load.
func TestH_WARPScannerCheckedAtLoad(t *testing.T) {
	_, err := NewWARPEndpoint(hTestContext(t), nil, hLogger(), "warp-tag", option.WARPEndpointOptions{
		Scanner: &option.WARPScannerOptions{Enabled: true, ProbeInterval: badoption.Duration(-time.Second)},
	})
	require.ErrorContains(t, err, "probe_interval")
}
