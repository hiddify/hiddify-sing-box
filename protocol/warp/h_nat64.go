package warp

import (
	"bufio"
	"context"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/hiddify/nat64"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// WARP places a tunnel's exit in the country of the address that dials it. A WireGuard tunnel
// behind a detour that is itself WARP (WireGuard in MASQUE) is dialled from the outer tunnel's
// address, which carries the user's country, so it exits there. With nat64, such an endpoint
// dials its IPv4 peer as [prefix::a.b.c.d]:port through a public NAT64 abroad: Cloudflare sees the
// NAT64's address, and the exit is in its country.
//
// Each gateway is probed through the detour first (a TCP connect to probe_address embedded in
// its prefix, all at once, each within probe_timeout). The first that answered becomes the peer,
// the others that answered its fallback addresses, and in auto mode the peer itself and
// fallback_address follow, dialled directly. When none answers, auto mode dials directly (and
// says that the exit is in the user's country), and only mode dials the gateways anyway, so it
// fails rather than leaks the country. The gateway that worked last is tried first next time.
// IPv6 costs 20 bytes more per packet, so the tunnel's MTU is capped at nat64.mtu.
//
// In mode masque (MASQUE in MASQUE, Aether's --mim with --nat64) the MASQUE peer goes the same
// way: the first gateway that answered carries it, as [prefix::a.b.c.d]:port. MASQUE has no
// fallback addresses, so auto mode dials directly only when none answers. MASQUE keeps its own
// MTU (at least 1280); nat64.mtu does not apply to it.

const (
	nat64Off  = "off"
	nat64Auto = "auto"
	nat64Only = "only"

	defaultNAT64ProbeTimeout = 4 * time.Second
	defaultNAT64MTU          = 1200
)

var defaultNAT64ProbeAddress = netip.MustParseAddrPort("1.1.1.1:443")

// nat64HandshakeWatch is how often, and how long, a new tunnel is checked for the gateway its
// first handshake went through.
var (
	nat64HandshakeWatchInterval = 5 * time.Second
	nat64HandshakeWatchFor      = 2 * time.Minute
)

type nat64Settings struct {
	mode      string
	countries []string
	prefixes  []netip.Prefix
	timeout   time.Duration
	probe     netip.AddrPort
	mtu       uint32
}

// parseNAT64 reads and checks the nat64 block; a nil block is off.
func parseNAT64(options *option.WARPNAT64Options) (nat64Settings, error) {
	settings := nat64Settings{mode: nat64Off, timeout: defaultNAT64ProbeTimeout, probe: defaultNAT64ProbeAddress, mtu: defaultNAT64MTU}
	if options == nil {
		return settings, nil
	}
	for _, country := range options.Countries {
		if err := nat64.CheckCountry(country); err != nil {
			return settings, E.Cause(err, "warp nat64.countries")
		}
		settings.countries = append(settings.countries, strings.ToUpper(strings.TrimSpace(country)))
	}
	for _, text := range options.Prefixes {
		prefix, err := nat64.ParsePrefix(text)
		if err != nil {
			return settings, E.Cause(err, "warp nat64.prefixes")
		}
		settings.prefixes = append(settings.prefixes, prefix)
	}
	switch strings.ToLower(strings.TrimSpace(options.Mode)) {
	case "":
		if len(settings.countries) > 0 || len(settings.prefixes) > 0 {
			settings.mode = nat64Only
		}
	case nat64Off:
	case nat64Auto:
		settings.mode = nat64Auto
	case nat64Only:
		settings.mode = nat64Only
	default:
		return settings, E.New("warp: unknown nat64.mode: ", options.Mode, ` (expected "off", "auto" or "only")`)
	}
	if options.ProbeTimeout < 0 {
		return settings, E.New("warp: nat64.probe_timeout is negative")
	}
	if options.ProbeTimeout > 0 {
		settings.timeout = time.Duration(options.ProbeTimeout)
	}
	if options.ProbeAddress != "" {
		probe, err := netip.ParseAddrPort(strings.TrimSpace(options.ProbeAddress))
		if err != nil || !probe.Addr().Unmap().Is4() || probe.Port() == 0 {
			return settings, E.New("warp: nat64.probe_address ", options.ProbeAddress, " is not an IPv4 address and port")
		}
		settings.probe = netip.AddrPortFrom(probe.Addr().Unmap(), probe.Port())
	}
	if options.MTU > 0 {
		settings.mtu = options.MTU
	}
	return settings, nil
}

// checkNAT64 fails a nat64 block that cannot work, and warns about one that is not used.
func checkNAT64(ctx context.Context, logger log.ContextLogger, mode string, options *option.WARPEndpointOptions) error {
	settings, err := parseNAT64(options.NAT64)
	if err != nil {
		return err
	}
	if settings.mode == nat64Off {
		return nil
	}
	switch {
	case options.Detour == "":
		logger.WarnContext(ctx, "WARP: nat64 is not used without detour")
	case options.Server != "" && !nat64Server(options.Server):
		logger.WarnContext(ctx, "WARP: nat64 is not used with a server that is not an IP address")
	case mode == modeMASQUE && options.MASQUE != nil && options.MASQUE.UseIPv6:
		logger.WarnContext(ctx, "WARP: nat64 is not used with masque.use_ipv6: a NAT64 carries IPv4 only")
	}
	return nil
}

// nat64Routes routes plan's peer through the NAT64s that answer, when nat64 is on and the
// endpoint has a detour.
func (w *WARPEndpoint) nat64Routes(ctx context.Context, plan *peerPlan) {
	settings, err := parseNAT64(w.options.NAT64)
	if err != nil || settings.mode == nat64Off || w.options.Detour == "" || (w.options.Server != "" && !nat64Server(w.options.Server)) {
		return
	}
	direct, _ := netip.ParseAddr(plan.peer)
	direct = direct.Unmap()
	v4 := direct
	if !v4.Is4() {
		v4 = warpSeedIPv4 // every WARP address serves every device; NAT64 carries IPv4 only
	}
	candidates, err := nat64.Candidates(settings.countries, settings.prefixes, w.nat64Seed())
	if err != nil || len(candidates) == 0 {
		return // checked when the endpoint was made
	}
	if last := w.nat64Last.Load(); last != nil {
		candidates = nat64.Promote(candidates, *last)
	}
	answered := w.nat64Answering(ctx, settings, candidates)
	if ctx.Err() != nil {
		return
	}
	if len(answered) == 0 {
		if settings.mode == nat64Auto {
			w.logger.WarnContext(w.ctx, "WARP: no NAT64 answers through the detour, dialing ", plan.peer, " directly: the exit is in your own country")
			return
		}
		w.logger.WarnContext(w.ctx, "WARP: no NAT64 answers through the detour, trying them anyway (nat64 mode only)")
		answered = candidates
	}
	addresses := make([]netip.Addr, 0, len(answered)+len(plan.fallback)+1)
	for _, prefix := range answered {
		addresses = append(addresses, prefix.Embed(v4))
	}
	if settings.mode == nat64Auto {
		if direct.IsValid() {
			addresses = appendNew(addresses, direct)
		}
		for _, address := range plan.fallback {
			addresses = appendNew(addresses, address)
		}
	} else if len(w.options.FallbackAddress) > 0 {
		w.logger.InfoContext(w.ctx, "WARP: fallback_address is not used with nat64 mode only")
	}
	w.logger.InfoContext(w.ctx, "WARP: dialing the peer ", v4, " through the NAT64 ", answered[0])
	plan.peer = addresses[0].String()
	plan.fallback = addresses[1:]
	plan.mtu = settings.mtu
	plan.nat64 = answered
}

func appendNew(list []netip.Addr, address netip.Addr) []netip.Addr {
	for _, existing := range list {
		if existing == address {
			return list
		}
	}
	return append(list, address)
}

// nat64Seed spreads devices across the gateways of a tier: the device's id, else the endpoint's.
func (w *WARPEndpoint) nat64Seed() string {
	if profile := w.currentProfile(); profile != nil && profile.ID != "" {
		return profile.ID
	}
	return w.uniqueID
}

// nat64Answering probes every candidate through the detour at once, and returns those that
// answered, in candidate order.
func (w *WARPEndpoint) nat64Answering(ctx context.Context, settings nat64Settings, candidates []nat64.Prefix) []nat64.Prefix {
	dial := w.nat64Dial
	if dial == nil {
		probeDialer, err := dialer.NewWithOptions(dialer.Options{Context: w.ctx, Options: w.options.DialerOptions, ResolverOnDetour: true})
		if err != nil {
			w.logger.ErrorContext(w.ctx, "WARP NAT64: ", err)
			return nil
		}
		dial = func(ctx context.Context, address netip.AddrPort) error {
			conn, err := probeDialer.DialContext(ctx, N.NetworkTCP, M.SocksaddrFromNetIP(address))
			if err != nil {
				return err
			}
			return conn.Close()
		}
	}
	answers := make([]bool, len(candidates))
	var wait sync.WaitGroup
	for i, prefix := range candidates {
		wait.Add(1)
		go func() {
			defer wait.Done()
			probeCtx, cancel := context.WithTimeout(ctx, settings.timeout)
			defer cancel()
			err := dial(probeCtx, netip.AddrPortFrom(prefix.Embed(settings.probe.Addr()), settings.probe.Port()))
			if err != nil {
				w.logger.DebugContext(w.ctx, "WARP NAT64: ", prefix, " does not answer: ", err)
				return
			}
			answers[i] = true
		}()
	}
	wait.Wait()
	var answered []nat64.Prefix
	for i, prefix := range candidates {
		if answers[i] {
			answered = append(answered, prefix)
		}
	}
	return answered
}

// watchNAT64 remembers the gateway the first handshake of inner went through, to try it first
// at the next start.
func (w *WARPEndpoint) watchNAT64(done <-chan struct{}, inner adapter.Outbound, plan *peerPlan) {
	deadline := time.Now().Add(nat64HandshakeWatchFor)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			return
		case <-w.ctx.Done():
			return
		case <-time.After(nat64HandshakeWatchInterval):
		}
		lastHandshake, _ := peerStatus(inner)
		if lastHandshake.IsZero() {
			continue
		}
		if prefix, found := nat64.Find(plan.nat64, peerEndpoint(inner).Addr()); found {
			net := prefix.Net
			w.nat64Last.Store(&net)
			w.logger.InfoContext(w.ctx, "WARP: connected through the NAT64 ", prefix)
		} else {
			w.logger.WarnContext(w.ctx, "WARP: connected directly, not through a NAT64: the exit is in your own country")
		}
		return
	}
}

// peerEndpoint is the address the inner device sends to.
func peerEndpoint(inner adapter.Outbound) netip.AddrPort {
	getter, isGetter := inner.(interface{ IpcGet() (string, error) })
	if !isGetter {
		return netip.AddrPort{}
	}
	status, err := getter.IpcGet()
	if err != nil {
		return netip.AddrPort{}
	}
	scanner := bufio.NewScanner(strings.NewReader(status))
	for scanner.Scan() {
		if value, found := strings.CutPrefix(scanner.Text(), "endpoint="); found {
			address, _ := netip.ParseAddrPort(value)
			return address
		}
	}
	return netip.AddrPort{}
}

// nat64Server reports whether a server set on the endpoint can go through a NAT64: an IP address
// (Aether's --gool-peer), which a NAT64 carries as its IPv4 form, not a name.
func nat64Server(server string) bool {
	_, err := netip.ParseAddr(server)
	return err == nil
}

// nat64MASQUEPeer is the address the MASQUE tunnel of mode masque dials for its IPv4 peer v4 at
// port: through the first NAT64 that answers, when nat64 is on and the endpoint has a detour.
// It reports false when the peer is dialed as it is: nat64 off, no detour, masque.use_ipv6 (as
// checkNAT64 warns), no IPv4 peer, or in auto mode no NAT64 answering.
func (w *WARPEndpoint) nat64MASQUEPeer(ctx context.Context, v4 netip.Addr, port uint16) (netip.AddrPort, bool) {
	settings, err := parseNAT64(w.options.NAT64)
	v4 = v4.Unmap()
	useIPv6 := w.options.MASQUE != nil && w.options.MASQUE.UseIPv6
	if err != nil || settings.mode == nat64Off || w.options.Detour == "" || useIPv6 || !v4.Is4() {
		return netip.AddrPort{}, false
	}
	candidates, err := nat64.Candidates(settings.countries, settings.prefixes, w.nat64Seed())
	if err != nil || len(candidates) == 0 {
		return netip.AddrPort{}, false // checked when the endpoint was made
	}
	if last := w.nat64Last.Load(); last != nil {
		candidates = nat64.Promote(candidates, *last)
	}
	answered := w.nat64Answering(ctx, settings, candidates)
	if ctx.Err() != nil {
		return netip.AddrPort{}, false
	}
	if len(answered) == 0 {
		if settings.mode == nat64Auto {
			w.logger.WarnContext(w.ctx, "WARP: no NAT64 answers through the detour, dialing the MASQUE peer ", v4, " directly: the exit is in your own country")
			return netip.AddrPort{}, false
		}
		w.logger.WarnContext(w.ctx, "WARP: no NAT64 answers through the detour, trying the first anyway (nat64 mode only)")
		answered = candidates
	}
	gateway := answered[0]
	net := gateway.Net
	w.nat64Last.Store(&net) // MASQUE dials only this one: it is the one to try first next time
	w.logger.InfoContext(w.ctx, "WARP: dialing the MASQUE peer ", v4, " through the NAT64 ", gateway)
	return netip.AddrPortFrom(gateway.Embed(v4), port), true
}
