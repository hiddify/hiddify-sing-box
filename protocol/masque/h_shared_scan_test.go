package masque

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/warpscan"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"

	"github.com/stretchr/testify/require"
)

// hProbeCounter is a network that answers no probe, and counts them.
type hProbeCounter struct {
	access       sync.Mutex
	running, max int
	targets      map[netip.AddrPort]int
}

func (c *hProbeCounter) probe(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
	c.access.Lock()
	if c.targets == nil {
		c.targets = map[netip.AddrPort]int{}
	}
	c.targets[addrPort]++
	c.running++
	c.max = max(c.max, c.running)
	c.access.Unlock()
	select {
	case <-ctx.Done():
	case <-time.After(20 * time.Millisecond):
	}
	c.access.Lock()
	c.running--
	c.access.Unlock()
	return 0, errors.New("no answer")
}

// hProfile are the scanners of a profile's proxies: they share the store, as those that reach the
// network directly do.
func hProfile(t *testing.T, count int, probe warpscan.Probe, options func(i int) option.WARPScannerOptions, serverName func(i int) string) []*masqueScanner {
	first := hScannerWith(t, nil, probe)
	scanners := make([]*masqueScanner, count)
	for i := range scanners {
		scannerOptions := options(i)
		scanner := hScannerWith(t, &scannerOptions, probe)
		scanner.store, scanner.book = first.store, first.book
		scanner.options.ServerName = serverName(i)
		scanners[i] = scanner
	}
	return scanners
}

func hEach(scanners []*masqueScanner, run func(scanner *masqueScanner)) {
	var wait sync.WaitGroup
	for _, scanner := range scanners {
		wait.Add(1)
		go func() {
			defer wait.Done()
			run(scanner)
		}()
	}
	wait.Wait()
}

func hDefaults(int) option.WARPScannerOptions { return option.WARPScannerOptions{Enabled: true} }

func hSameName(int) string { return "" }

// hiddify-core#271: the proxies of a profile start together. Their first scan is one: each of the
// 14 HTTP/3 targets is probed once, few at a time, however many proxies ask.
func TestH_MASQUEFirstScanShared(t *testing.T) {
	var network hProbeCounter
	hEach(hProfile(t, 8, network.probe, hDefaults, hSameName), func(scanner *masqueScanner) {
		_, err := scanner.Scan(context.Background(), false, nil)
		require.Error(t, err)
	})
	require.Len(t, network.targets, 14)
	for target, probes := range network.targets {
		require.Equal(t, 1, probes, target)
	}
	require.LessOrEqual(t, network.max, 4)
}

// So is the look for another endpoint after failed connects.
func TestH_MASQUENextEndpointShared(t *testing.T) {
	var network hProbeCounter
	failed := endpointAddr(netip.MustParseAddrPort("162.159.198.1:443"), false)
	scanners := hProfile(t, 8, network.probe, hDefaults, hSameName)
	for _, scanner := range scanners {
		scanner.searching[false] = true // no background search in this test
	}
	hEach(scanners, func(scanner *masqueScanner) { require.Nil(t, scanner.NextEndpoint(failed, false)) })
	require.Len(t, network.targets, 13)
	for target, probes := range network.targets {
		require.Equal(t, 1, probes, target)
	}
}

// Proxies whose probes differ (here in their server name) scan apart, within one limit; one that
// sets its concurrency keeps it.
func TestH_MASQUEProbeLimit(t *testing.T) {
	names := []string{"a.example", "b.example", "c.example", "d.example", "e.example", "f.example"}
	name := func(i int) string { return names[i] }
	scan := func(scanner *masqueScanner) { _, _ = scanner.Scan(context.Background(), false, nil) }

	var network hProbeCounter
	hEach(hProfile(t, len(names), network.probe, hDefaults, name), scan)
	require.Equal(t, 4, network.max)

	var stealth hProbeCounter
	hEach(hProfile(t, len(names), stealth.probe, func(int) option.WARPScannerOptions {
		return option.WARPScannerOptions{Enabled: true, Mode: option.WARPScanModeStealth, ProbeInterval: 1}
	}, name), scan)
	require.LessOrEqual(t, stealth.max, 4)

	var configured hProbeCounter
	hEach(hProfile(t, 1, configured.probe, func(int) option.WARPScannerOptions {
		return option.WARPScannerOptions{Enabled: true, Concurrency: 10}
	}, name), scan)
	require.Equal(t, 10, configured.max)
}

// A proxy that is closed during the shared scan does not end it for the others.
func TestH_MASQUESharedScanLeft(t *testing.T) {
	started := make(chan struct{})
	var once sync.Once
	probe := func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
		once.Do(func() { close(started) })
		select {
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-time.After(200 * time.Millisecond):
			return time.Millisecond, nil
		}
	}
	scanners := hProfile(t, 2, probe, hDefaults, hSameName)
	leaving, leave := context.WithCancel(context.Background())
	left := make(chan error, 1)
	go func() {
		_, err := scanners[0].Scan(leaving, false, nil)
		left <- err
	}()
	<-started
	found := make(chan error, 1)
	go func() {
		_, err := scanners[1].Scan(context.Background(), false, nil)
		found <- err
	}()
	time.Sleep(50 * time.Millisecond) // the second joins
	leave()
	require.ErrorIs(t, <-left, context.Canceled)
	require.NoError(t, <-found)
}

// The start does not wait longer than search_timeout for a scan.
func TestH_MASQUEStartScanTimeout(t *testing.T) {
	probe := func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	options := &option.WARPScannerOptions{Enabled: true}
	options.SearchTimeout = 100_000_000 // 100ms
	start := time.Now()
	_, err := hScannerWith(t, options, probe).Scan(context.Background(), false, nil)
	require.ErrorContains(t, err, "nothing answered in 100ms")
	require.Less(t, time.Since(start), 2*time.Second)
}

// Auto: once one HTTP version has an endpoint, the scan of a blocked one holds the start up for
// otherVersionWait only.
func TestH_SelectEndpointsStopsBlockedVersion(t *testing.T) {
	defer func(wait time.Duration) { otherVersionWait = wait }(otherVersionWait)
	otherVersionWait = 50 * time.Millisecond
	for _, blocked := range []bool{false, true} {
		scan := func(ctx context.Context, http2 bool) (net.Addr, error) {
			if http2 != blocked {
				return endpointAddr(netip.MustParseAddrPort("162.159.198.9:4443"), http2), nil
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(5 * time.Second):
				return nil, errors.New("the whole scan was waited for")
			}
		}
		start := time.Now()
		endpoint, h2Endpoint, mode, err := hSelect(t, masque.ModeAuto, false, scan)
		require.NoError(t, err)
		require.Less(t, time.Since(start), 2*time.Second)
		require.Equal(t, masque.ModeAuto, mode)
		if blocked {
			require.Equal(t, "162.159.198.9:4443", endpoint.String())
			require.Equal(t, "162.159.198.2:443", h2Endpoint.String(), "the profile's")
		} else {
			require.Equal(t, "162.159.198.1:443", endpoint.String(), "the profile's")
			require.Equal(t, "162.159.198.9:4443", h2Endpoint.String())
		}
	}
}

// A closed outbound ends the scan its start waits for.
func TestH_MASQUEStartScanEndsWithOutbound(t *testing.T) {
	probe := func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
		<-ctx.Done()
		return 0, ctx.Err()
	}
	outbound := &Outbound{done: make(chan struct{})}
	time.AfterFunc(50*time.Millisecond, func() { close(outbound.done) })
	start := time.Now()
	_, err := outbound.startScan(context.Background(), hScannerWith(t, &option.WARPScannerOptions{Enabled: true}, probe), false)
	require.ErrorIs(t, err, context.Canceled)
	require.Less(t, time.Since(start), time.Second)
}
