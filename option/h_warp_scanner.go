package option

import (
	"net/netip"
	"strconv"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badoption"
)

// H: WARPScannerOptions makes a WARP (WireGuard or MASQUE) client look for a Cloudflare endpoint
// that answers instead of using the profile's: the addresses that worked before are tried
// first, then random addresses in cidrs on ports.
type WARPScannerOptions struct {
	Enabled bool `json:"enabled,omitempty"`
	// Mode is a set of defaults for the fields left empty: "" for none, or "stealth" (see
	// WARPScanModeStealth).
	Mode WARPScanMode `json:"mode,omitempty"`
	// Ports are the only ports probed or used, for the saved endpoints and the last way too; the
	// profile's ports (WireGuard) or warpscan.MASQUEPorts (MASQUE) when empty.
	Ports badoption.Listable[uint16] `json:"ports,omitempty"`
	// PortOrder is the order of the ports among the new endpoints of a round (see
	// WARPScanPortOrder); a random mix when empty.
	PortOrder WARPScanPortOrder `json:"port_order,omitempty"`
	// CIDRs to pick addresses from; Cloudflare's WARP ranges when empty.
	CIDRs badoption.Listable[netip.Prefix] `json:"cidrs,omitempty"`
	// ExcludeAddresses are never probed nor used: an address excludes all its ports, an
	// address and port only that port.
	ExcludeAddresses badoption.Listable[WARPScanExclude] `json:"exclude_addresses,omitempty"`
	// Colos are the only Cloudflare data centers whose endpoints are used, by IATA airport code
	// ("FRA"); all when empty. ExcludeColos are never used, also when they are in Colos. An address
	// leads to a data center by the network's routes, so each range that answers is asked which one
	// (see edgescan.ColoFilter). One that does not say is used, unless Colos is set.
	Colos        badoption.Listable[WARPScanColo] `json:"colos,omitempty"`
	ExcludeColos badoption.Listable[WARPScanColo] `json:"exclude_colos,omitempty"`
	// MaxRTT is the slowest handshake accepted; 1s when zero.
	MaxRTT badoption.Duration `json:"max_rtt,omitempty"`
	// Timeout is the time a single probe waits for its handshake; 2s when zero.
	Timeout badoption.Duration `json:"timeout,omitempty"`
	// Count is the most addresses probed in one round of a scan; 64 when zero.
	Count int `json:"count,omitempty"`
	// Concurrency is the number of probes run at once; 8 on Android and iOS, 32 elsewhere, when
	// zero. MASQUE scans without it run at most 4 at once, all the outbounds together (see
	// warpscan.MASQUELimit).
	Concurrency int `json:"concurrency,omitempty"`
	// ProbeInterval is the least time between the starts of two probes of a scan, and
	// ProbeJitter a random extra of up to that much each time; no pacing when zero.
	ProbeInterval badoption.Duration `json:"probe_interval,omitempty"`
	ProbeJitter   badoption.Duration `json:"probe_jitter,omitempty"`
	// Enough ends a round once that many endpoints answered; 4 when zero.
	Enough int `json:"enough,omitempty"`
	// SearchNoise also looks for noise that gets through: when no endpoint answers with the noise
	// drawn first, the scan is tried again with the others, and the one that works gains a point
	// on the network (see warpscan.Book.OrderMethods). WireGuard and AmneziaWG try the packets of
	// warpscan.NoisePresets; MASQUE tries the TLS server names of warpscan.MASQUENoisePresets
	// (www.speedtest.net) next to its configured one.
	SearchNoise bool `json:"search_noise,omitempty"`
	// NoisePresets are the presets tried, in a weighted random order by their rating on the
	// network; each tunnel takes the names of its own presets. All of warpscan.NoisePresets
	// (WireGuard, AmneziaWG) and warpscan.MASQUENoisePresets (MASQUE) when empty.
	NoisePresets badoption.Listable[string] `json:"noise_presets,omitempty"`
	// EdgeSearchOptions: how long and how hard the search goes on.
	EdgeSearchOptions
}

// WARPScanMode names a set of scanner defaults.
type WARPScanMode string

// WARPScanModeStealth scans slowly and quietly, as Aether's stealth scan: concurrency 3,
// timeout 5s, probe_interval 160ms, probe_jitter 80ms, enough 1, port_order alternate-first,
// for the fields left empty (see edgescan.Effective).
const WARPScanModeStealth WARPScanMode = "stealth"

func (m *WARPScanMode) UnmarshalJSON(content []byte) error {
	var value string
	if err := json.Unmarshal(content, &value); err != nil {
		return err
	}
	mode := WARPScanMode(value)
	if err := mode.Check(); err != nil {
		return err
	}
	*m = mode
	return nil
}

// Check fails on a mode the scanner does not know.
func (m WARPScanMode) Check() error {
	switch m {
	case "", WARPScanModeStealth:
		return nil
	}
	return E.New("scanner: unknown mode: ", string(m), ` (expected "stealth" or none)`)
}

// WARPScanPortOrder orders the ports among the new endpoints of a round.
type WARPScanPortOrder string

const (
	// WARPScanPortOrderRandom mixes the ports at random, as the walk draws them (the default).
	WARPScanPortOrderRandom WARPScanPortOrder = "random"
	// WARPScanPortOrderGiven probes the ports in the order of ports, all the endpoints of one
	// port before the next.
	WARPScanPortOrderGiven WARPScanPortOrder = "given"
	// WARPScanPortOrderAlternateFirst probes the alternative HTTPS ports first, then 443, then
	// the others in the order of ports (see edgescan.AlternateFirstPorts).
	WARPScanPortOrderAlternateFirst WARPScanPortOrder = "alternate-first"
)

func (o *WARPScanPortOrder) UnmarshalJSON(content []byte) error {
	var value string
	if err := json.Unmarshal(content, &value); err != nil {
		return err
	}
	order := WARPScanPortOrder(value)
	if err := order.Check(); err != nil {
		return err
	}
	*o = order
	return nil
}

// Check fails on an order the scanner does not know.
func (o WARPScanPortOrder) Check() error {
	switch o {
	case "", WARPScanPortOrderRandom, WARPScanPortOrderGiven, WARPScanPortOrderAlternateFirst:
		return nil
	}
	return E.New("scanner: unknown port_order: ", string(o), ` (expected "random", "given" or "alternate-first")`)
}

// WARPScanExclude is an address ("162.159.198.1", "2606:4700:103::1"), which excludes all its
// ports, or an address and port ("162.159.198.1:443", "[2606:4700:103::1]:443").
type WARPScanExclude string

func (e *WARPScanExclude) UnmarshalJSON(content []byte) error {
	var value string
	if err := json.Unmarshal(content, &value); err != nil {
		return err
	}
	exclude := WARPScanExclude(value)
	if _, _, err := exclude.Parse(); err != nil {
		return err
	}
	*e = exclude
	return nil
}

// Parse returns the address and the port, 0 for every port.
func (e WARPScanExclude) Parse() (netip.Addr, uint16, error) {
	if address, err := netip.ParseAddr(string(e)); err == nil {
		return address.Unmap(), 0, nil
	}
	addrPort, err := netip.ParseAddrPort(string(e))
	if err != nil || addrPort.Port() == 0 {
		return netip.Addr{}, 0, E.New("scanner: exclude_addresses: ", strconv.Quote(string(e)), " is not an IP address or an IP address and port")
	}
	return addrPort.Addr().Unmap(), addrPort.Port(), nil
}

// WARPScanColo is a data center of Cloudflare, by the IATA code of its airport, in either case.
type WARPScanColo string

func (c *WARPScanColo) UnmarshalJSON(content []byte) error {
	var value string
	if err := json.Unmarshal(content, &value); err != nil {
		return err
	}
	colo := WARPScanColo(strings.ToUpper(value))
	if err := colo.Check(); err != nil {
		return err
	}
	*c = colo
	return nil
}

// Check fails on what is no airport code.
func (c WARPScanColo) Check() error {
	valid := len(c) == 3
	for _, letter := range []byte(c) {
		valid = valid && (letter >= 'A' && letter <= 'Z' || letter >= 'a' && letter <= 'z')
	}
	if !valid {
		return E.New("scanner: ", strconv.Quote(string(c)), ` is not an airport code of three letters, such as "FRA"`)
	}
	return nil
}

// FiltersColos reports whether the options leave data centers out.
func (o *WARPScannerOptions) FiltersColos() bool {
	return o != nil && (len(o.Colos) > 0 || len(o.ExcludeColos) > 0)
}

// Check fails on a mode, port order, excluded address or data center the scanner does not know.
func (o *WARPScannerOptions) Check() error {
	if o == nil {
		return nil
	}
	if err := o.Mode.Check(); err != nil {
		return err
	}
	if err := o.PortOrder.Check(); err != nil {
		return err
	}
	for _, exclude := range o.ExcludeAddresses {
		if _, _, err := exclude.Parse(); err != nil {
			return err
		}
	}
	for _, colos := range []badoption.Listable[WARPScanColo]{o.Colos, o.ExcludeColos} {
		for _, colo := range colos {
			if err := colo.Check(); err != nil {
				return err
			}
		}
	}
	if o.ProbeInterval < 0 || o.ProbeJitter < 0 {
		return E.New("scanner: probe_interval and probe_jitter cannot be negative")
	}
	if o.Enough < 0 {
		return E.New("scanner: enough cannot be negative")
	}
	return nil
}
