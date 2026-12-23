package edgescan

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// hStarts runs a scan of request and returns when each probe started, in order.
func hStarts(t *testing.T, request Request, answer bool) []time.Time {
	var (
		access sync.Mutex
		starts []time.Time
	)
	request.Probe = func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
		access.Lock()
		starts = append(starts, time.Now())
		access.Unlock()
		if answer {
			return time.Millisecond, nil
		}
		return 0, errors.New("no answer")
	}
	_, _ = Scan(context.Background(), log.NewNOPFactory().Logger(), request)
	return starts
}

func hSmallRequest(count int) Request {
	return Request{
		Options: &option.WARPScannerOptions{
			Concurrency: 8,
			Count:       count,
			CIDRs:       badoption.Listable[netip.Prefix]{netip.MustParsePrefix("192.0.2.0/24")},
			Ports:       badoption.Listable[uint16]{1},
		},
		IPv4:    true,
		Book:    NewBook(),
		Network: "home",
	}
}

// probe_interval spaces the starts of the probes, even with many workers; without it they all
// start at once.
func TestH_ScanProbeInterval(t *testing.T) {
	request := hSmallRequest(5)
	request.Options.ProbeInterval = badoption.Duration(50 * time.Millisecond)
	starts := hStarts(t, request, false)
	require.Len(t, starts, 5)
	for i := 1; i < len(starts); i++ {
		require.GreaterOrEqual(t, starts[i].Sub(starts[i-1]), 40*time.Millisecond, "probe %d", i)
	}

	starts = hStarts(t, hSmallRequest(5), false)
	require.Len(t, starts, 5)
	require.Less(t, starts[4].Sub(starts[0]), 40*time.Millisecond, "no pacing by default")
}

// probe_jitter adds up to its value to each wait, and only that.
func TestH_PaceJitter(t *testing.T) {
	previous := randomUint64
	defer func() { randomUint64 = previous }()
	randomUint64 = func() uint64 { return uint64(30 * time.Millisecond) }
	start := time.Now()
	require.True(t, pace(context.Background(), 10*time.Millisecond, 50*time.Millisecond))
	require.GreaterOrEqual(t, time.Since(start), 40*time.Millisecond)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	require.False(t, pace(ctx, time.Hour, 0), "an ended scan does not wait")
}

// enough ends a round after that many answers.
func TestH_ScanEnoughOption(t *testing.T) {
	request := hSmallRequest(10)
	request.Options.Concurrency = 1
	request.Options.Enough = 1
	request.Probe = func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
		return time.Millisecond, nil
	}
	results, err := Scan(context.Background(), log.NewNOPFactory().Logger(), request)
	require.NoError(t, err)
	require.Len(t, results, 1)

	request.Options.Enough = 0
	request.Book = NewBook()
	results, err = Scan(context.Background(), log.NewNOPFactory().Logger(), request)
	require.NoError(t, err)
	require.Len(t, results, enoughResults, "4 by default, as before")
}

// port_order orders the new endpoints by port: given in the order of ports, alternate-first with
// the alternative HTTPS ports, then 443, then the rest.
func TestH_ScanPortOrder(t *testing.T) {
	ports := badoption.Listable[uint16]{443, 500, 1701, 4443, 4500, 8095, 8443}
	for _, test := range []struct {
		order option.WARPScanPortOrder
		want  []uint16
	}{
		{option.WARPScanPortOrderGiven, []uint16{443, 500, 1701, 4443, 4500, 8095, 8443}},
		{option.WARPScanPortOrderAlternateFirst, []uint16{4443, 8095, 8443, 443, 4500, 1701, 500}},
	} {
		var probed []uint16
		request := Request{
			Options: &option.WARPScannerOptions{
				Concurrency: 1,
				Count:       64,
				PortOrder:   test.order,
				CIDRs:       badoption.Listable[netip.Prefix]{netip.MustParsePrefix("162.159.198.1/32"), netip.MustParsePrefix("162.159.198.2/32")},
				Ports:       ports,
			},
			IPv4:    true,
			Book:    NewBook(),
			Network: "home",
			Probe: func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
				probed = append(probed, addrPort.Port())
				return 0, errors.New("no answer")
			},
		}
		_, err := Scan(context.Background(), log.NewNOPFactory().Logger(), request)
		require.Error(t, err)
		require.Len(t, probed, 14, "every address on every port")
		var order []uint16
		for _, port := range probed {
			if len(order) == 0 || order[len(order)-1] != port {
				order = append(order, port)
			}
		}
		require.Equal(t, test.want, order, test.order)
	}
}

// Without port_order, the walk mixes the ports.
func TestH_ScanPortOrderDefaultMixes(t *testing.T) {
	rank := portRank("", []uint16{1, 2})
	require.Nil(t, rank)
	rank = portRank(option.WARPScanPortOrderRandom, []uint16{1, 2})
	require.Nil(t, rank)
}

// mode stealth fills the fields left empty with Aether's stealth values, and keeps the others.
func TestH_EffectiveStealth(t *testing.T) {
	effective, err := Effective(&option.WARPScannerOptions{Mode: option.WARPScanModeStealth, Concurrency: 5})
	require.NoError(t, err)
	require.Equal(t, 5, effective.Concurrency, "a field set keeps its value")
	require.Equal(t, badoption.Duration(5*time.Second), effective.Timeout)
	require.Equal(t, badoption.Duration(160*time.Millisecond), effective.ProbeInterval)
	require.Equal(t, badoption.Duration(80*time.Millisecond), effective.ProbeJitter)
	require.Equal(t, 1, effective.Enough)
	require.Equal(t, option.WARPScanPortOrderAlternateFirst, effective.PortOrder)

	plain, err := Effective(&option.WARPScannerOptions{Concurrency: 5})
	require.NoError(t, err)
	require.Equal(t, option.WARPScannerOptions{Concurrency: 5}, plain, "no mode, no change")

	_, err = Effective(&option.WARPScannerOptions{Mode: "loud"})
	require.Error(t, err)
	_, err = Effective(&option.WARPScannerOptions{ProbeInterval: -1})
	require.Error(t, err)
}

// A stealth scan runs at most 3 probes at once and spaces them.
func TestH_ScanStealthPaced(t *testing.T) {
	request := hSmallRequest(4)
	request.Options.Concurrency = 0
	request.Options.Mode = option.WARPScanModeStealth
	starts := hStarts(t, request, false)
	require.Len(t, starts, 4)
	for i := 1; i < len(starts); i++ {
		require.GreaterOrEqual(t, starts[i].Sub(starts[i-1]), 150*time.Millisecond)
	}
}

// A config with an unknown mode or port order, or a bad excluded address, fails to load.
func TestH_ScannerOptionsJSON(t *testing.T) {
	var options option.WARPScannerOptions
	require.NoError(t, json.Unmarshal([]byte(`{"mode":"stealth","port_order":"alternate-first","probe_interval":"160ms","probe_jitter":"80ms","enough":1,"exclude_addresses":["162.159.198.1","[2606:4700:103::1]:443"]}`), &options))
	require.Equal(t, option.WARPScanModeStealth, options.Mode)
	require.Equal(t, option.WARPScanPortOrderAlternateFirst, options.PortOrder)
	require.Equal(t, badoption.Duration(160*time.Millisecond), options.ProbeInterval)
	require.Len(t, options.ExcludeAddresses, 2)
	for _, bad := range []string{`{"mode":"loud"}`, `{"port_order":"sorted"}`, `{"exclude_addresses":["162.159.198"]}`, `{"exclude_addresses":"1.1.1.1:0"}`} {
		require.Error(t, json.Unmarshal([]byte(bad), &option.WARPScannerOptions{}), bad)
	}
	content, err := json.Marshal(options)
	require.NoError(t, err)
	var again option.WARPScannerOptions
	require.NoError(t, json.Unmarshal(content, &again))
	require.Equal(t, options, again)
}

// exclude_addresses: an address drops all its ports, known or new; an address and port only that
// port; the others stay, known ones first.
func TestH_ScanExcludeAddresses(t *testing.T) {
	book := NewBook()
	now := time.Now()
	gone := netip.MustParseAddrPort("162.159.198.1:443")
	kept := netip.MustParseAddrPort("162.159.198.2:443")
	book.Success("home", gone, time.Millisecond, now)
	book.Success("home", kept, time.Millisecond, now)
	var probed []netip.AddrPort
	request := Request{
		Options: &option.WARPScannerOptions{
			Concurrency: 1,
			Count:       64,
			CIDRs:       badoption.Listable[netip.Prefix]{netip.MustParsePrefix("162.159.198.1/32"), netip.MustParsePrefix("162.159.198.2/32")},
			Ports:       badoption.Listable[uint16]{443, 500, 8443},
			ExcludeAddresses: badoption.Listable[option.WARPScanExclude]{
				"162.159.198.1", "162.159.198.2:8443",
			},
		},
		IPv4:    true,
		Book:    book,
		Network: "home",
		Probe: func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
			probed = append(probed, addrPort)
			return 0, errors.New("no answer")
		},
	}
	_, err := Scan(context.Background(), log.NewNOPFactory().Logger(), request)
	require.Error(t, err)
	require.Equal(t, []netip.AddrPort{kept, netip.MustParseAddrPort("162.159.198.2:500")}, probed)

	require.True(t, Excluded(request.Options, netip.MustParseAddrPort("[::ffff:162.159.198.1]:2408")), "any port, mapped or not")
	require.True(t, Excluded(request.Options, netip.MustParseAddrPort("162.159.198.2:8443")))
	require.False(t, Excluded(request.Options, kept))
	require.False(t, Excluded(nil, kept))

	request.Options.ExcludeAddresses = badoption.Listable[option.WARPScanExclude]{"162.159.198.1", "162.159.198.2"}
	_, err = Scan(context.Background(), log.NewNOPFactory().Logger(), request)
	require.ErrorContains(t, err, "no address to scan")
}

// ports holds for the saved endpoints too: one that worked on another port is neither probed nor
// taken as a last way (hiddify-core#272: the port of a link was ignored).
func TestH_ScanKeepsToPorts(t *testing.T) {
	book, now := NewBook(), time.Now()
	saved := netip.MustParseAddrPort("162.159.198.2:1701")
	wanted := netip.MustParseAddrPort("162.159.198.2:8443")
	book.Success("home", saved, time.Millisecond, now)
	var probed []netip.AddrPort
	request := Request{
		Options: &option.WARPScannerOptions{
			Concurrency: 1,
			CIDRs:       badoption.Listable[netip.Prefix]{netip.MustParsePrefix("162.159.198.2/32")},
			Ports:       badoption.Listable[uint16]{8443},
		},
		IPv4:    true,
		Book:    book,
		Network: "home",
		Probe: func(ctx context.Context, addrPort netip.AddrPort) (time.Duration, error) {
			probed = append(probed, addrPort)
			return time.Millisecond, nil
		},
	}
	results, err := Scan(context.Background(), log.NewNOPFactory().Logger(), request)
	require.NoError(t, err)
	require.Equal(t, wanted, results[0].AddrPort)
	require.Equal(t, []netip.AddrPort{wanted}, probed)
	require.True(t, Excluded(request.Options, saved))
	require.False(t, Excluded(request.Options, wanted))
}
