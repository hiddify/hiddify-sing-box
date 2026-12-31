package edgescan

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
)

// The defaults of option.WARPScanModeStealth, as Aether's stealth scan (prober.rs, 7e5073c): few
// probes at once, spaced and jittered, the alternative HTTPS ports first, and the first answer is
// enough.
var StealthDefaults = option.WARPScannerOptions{
	Concurrency:   3,
	Timeout:       badoption.Duration(5 * time.Second),
	ProbeInterval: badoption.Duration(160 * time.Millisecond),
	ProbeJitter:   badoption.Duration(80 * time.Millisecond),
	Enough:        1,
	PortOrder:     option.WARPScanPortOrderAlternateFirst,
}

// AlternateFirstPorts is the order of port_order alternate-first, Aether's stealth order: the
// alternative HTTPS ports, then 443, then the IPsec and L2TP ports. The ports of a scan that are
// not listed come after, in their order.
var AlternateFirstPorts = []uint16{4443, 8095, 8443, 443, 4500, 1701, 500}

// Effective is options with the defaults of its mode in the fields it leaves empty; an error
// when options are not valid (see option.WARPScannerOptions.Check).
func Effective(options *option.WARPScannerOptions) (option.WARPScannerOptions, error) {
	if options == nil {
		return option.WARPScannerOptions{}, nil
	}
	if err := options.Check(); err != nil {
		return option.WARPScannerOptions{}, err
	}
	effective := *options
	if effective.Mode == option.WARPScanModeStealth {
		defaults := StealthDefaults
		if effective.Concurrency == 0 {
			effective.Concurrency = defaults.Concurrency
		}
		if effective.Timeout == 0 {
			effective.Timeout = defaults.Timeout
		}
		if effective.ProbeInterval == 0 {
			effective.ProbeInterval = defaults.ProbeInterval
		}
		if effective.ProbeJitter == 0 {
			effective.ProbeJitter = defaults.ProbeJitter
		}
		if effective.Enough == 0 {
			effective.Enough = defaults.Enough
		}
		if effective.PortOrder == "" {
			effective.PortOrder = defaults.PortOrder
		}
	}
	return effective, nil
}

// pace waits interval and a random extra of up to jitter before the next probe starts; false
// when ctx ends first.
func pace(ctx context.Context, interval, jitter time.Duration) bool {
	wait := interval
	if jitter > 0 {
		wait += time.Duration(randomUint64() % uint64(jitter+1))
	}
	if wait <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// portRank is the rank of each port under order, nil for the random mix of the walk.
func portRank(order option.WARPScanPortOrder, ports []uint16) func(port uint16) int {
	var first []uint16
	switch order {
	case option.WARPScanPortOrderGiven:
	case option.WARPScanPortOrderAlternateFirst:
		first = AlternateFirstPorts
	default:
		return nil
	}
	return func(port uint16) int {
		if i := slices.Index(first, port); i >= 0 {
			return i
		}
		if i := slices.Index(ports, port); i >= 0 {
			return len(first) + i
		}
		return len(first) + len(ports)
	}
}

// exclusion is what a scan never tries: whole addresses, addresses on one port, and with ports set
// every other port, saved endpoints included: a port of the config is a choice, not a hint.
type exclusion struct {
	addresses map[netip.Addr]bool
	addrPorts map[netip.AddrPort]bool
	ports     []uint16
	colos     *ColoFilter // leaves out the ranges known to lead to a data center it does not allow
}

func newExclusion(addrPorts []netip.AddrPort, options *option.WARPScannerOptions) exclusion {
	e := exclusion{addresses: make(map[netip.Addr]bool), addrPorts: make(map[netip.AddrPort]bool), ports: options.Ports}
	for _, addrPort := range addrPorts {
		e.addrPorts[netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port())] = true
	}
	for _, exclude := range options.ExcludeAddresses {
		address, port, err := exclude.Parse()
		if err != nil {
			continue // Effective failed the scan on it already
		}
		if port == 0 {
			e.addresses[address] = true
		} else {
			e.addrPorts[netip.AddrPortFrom(address, port)] = true
		}
	}
	return e
}

func (e exclusion) has(addrPort netip.AddrPort) bool {
	if len(e.ports) > 0 && !slices.Contains(e.ports, addrPort.Port()) {
		return true
	}
	address := addrPort.Addr().Unmap()
	return e.colos.Rejects(address) || e.addresses[address] || e.addrPorts[netip.AddrPortFrom(address, addrPort.Port())]
}

// Excluded reports whether options' exclude_addresses or ports rule addrPort out: an endpoint the
// scanner must not use, such as a last way.
func Excluded(options *option.WARPScannerOptions, addrPort netip.AddrPort) bool {
	if options == nil {
		return false
	}
	return newExclusion(nil, options).has(addrPort)
}
