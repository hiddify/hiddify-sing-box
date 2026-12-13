package psiphon

import (
	"context"
	"errors"
	"net/netip"
	"runtime"
	"slices"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/parameters"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/edgescan"
	"github.com/sagernet/sing-box/hiddify/rating"
	"github.com/sagernet/sing-box/option"
)

// The tunnel core's own connections always go through an upstream proxy (the outbound's SOCKS
// bridge, see Start), which carries TCP only: the QUIC and in-proxy (WebRTC) protocols are left
// out by the core then. They are named, and in-proxy turned off, so the core does not spend its
// candidates on them.
var (
	// firstHopProtocols are tried when Psiphon is the first hop: every protocol that is not
	// in-proxy, the fork's CDN fronted ones included.
	firstHopProtocols = []string{
		"SSH",
		"OSSH",
		"TLS-OSSH",
		"UNFRONTED-MEEK-OSSH",
		"UNFRONTED-MEEK-HTTPS-OSSH",
		"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
		"QUIC-OSSH",
		"SHADOWSOCKS-OSSH",
		"FRONTED-MEEK-OSSH",
		"FRONTED-MEEK-CDN-OSSH",
		"FRONTED-MEEK-HTTP-OSSH",
		"FRONTED-MEEK-CDN-HTTP-OSSH",
		"FRONTED-MEEK-QUIC-OSSH",
		"FRONTED-MEEK-CDN-QUIC-OSSH",
	}
	// chainedProtocols are tried behind another proxy: the TCP ones.
	chainedProtocols = []string{
		"SSH",
		"OSSH",
		"TLS-OSSH",
		"UNFRONTED-MEEK-OSSH",
		"UNFRONTED-MEEK-HTTPS-OSSH",
		"UNFRONTED-MEEK-SESSION-TICKET-OSSH",
		"SHADOWSOCKS-OSSH",
		"FRONTED-MEEK-OSSH",
		"FRONTED-MEEK-CDN-OSSH",
		"FRONTED-MEEK-HTTP-OSSH",
		"FRONTED-MEEK-CDN-HTTP-OSSH",
	}
)

// defaultClientPlatform names the system the way Psiphon's own clients do (it chooses tactics
// by it); the example app's name it had before told Psiphon nothing.
var defaultClientPlatform = func() string {
	switch runtime.GOOS {
	case "android":
		return "Android_hiddify"
	case "ios":
		return "iOS_hiddify"
	case "darwin":
		return "macOS_hiddify"
	case "windows":
		return "Windows_hiddify"
	default:
		return "Linux_hiddify"
	}
}()

// applyTunnelProtocols sets what the tunnel core tries, where config leaves it unset. As the
// first hop: every TCP and QUIC protocol, and the fork's CDN fronting scan of its built-in edges
// after the ones the scanner found. Behind another proxy, which already gets out: the TCP
// protocols, without tactics, whose requests only slow the start there.
func applyTunnelProtocols(config *psiphon.Config, options option.PsiphonOutboundOptions) {
	// the warnings and errors that explain an attempt that failed, and the regions on offer, are
	// diagnostic notices (see h_report.go); the core reports the edge it connected over in one too
	// (see edgeScanner)
	config.EmitDiagnosticNotices = true
	zero := 0.0
	if config.InproxyTunnelProtocolSelectionProbability == nil {
		config.InproxyTunnelProtocolSelectionProbability = &zero
	}
	if config.InproxyTunnelProtocolPreferProbability == nil {
		config.InproxyTunnelProtocolPreferProbability = &zero
	}
	if !scannerEnabled(options) {
		if len(config.LimitTunnelProtocols) == 0 {
			config.LimitTunnelProtocols = chainedProtocols
			config.DisableTactics = true
		}
		return
	}
	if len(config.LimitTunnelProtocols) == 0 {
		config.LimitTunnelProtocols = firstHopProtocols
	}
	config.FrontedMeekCDNScanUseBuiltInSpec = true
	if options.Scanner != nil && len(options.Scanner.Sets) > 0 {
		config.FrontedMeekCDNScanBuiltInSets = options.Scanner.Sets
	}
}

// scanEdges runs the scanner before the tunnel core starts, and puts the edges that answered
// first in the core's CDN fronting scan. The network it detected names the core's network too,
// so the core keeps what worked on each network apart, unless network_id fixes it.
func (h *Outbound) scanEdges() {
	if h.scanner == nil {
		return
	}
	h.scanner.beginAttempt()
	network, results, err := h.scanner.Scan()
	h.useScan(network, results, err)
}

// useScan sets the tunnel core's next attempt from a scan: its network, the CDN routes that
// answered, and the protocols it tries first.
func (h *Outbound) useScan(network edgescan.NetworkInfo, results []edgescan.Result, err error) {
	config := h.psiphon.config
	if !h.fixedNetworkID && network.Name != "" {
		config.NetworkID = network.Name
	}
	var overrides parameters.FrontedMeekDialOverrideSpecs
	if err != nil {
		h.logger.Warn(scannerName, ": ", err, "; Psiphon scans the built-in edges itself")
	} else if len(results) > 0 { // none in direct mode, which does not scan the edges
		overrides = frontingOverrides(results, h.scanner.candidates(), h.scanner.setOf)
		h.logger.Info(scannerName, ": ", len(results), " edges answered, best ", results[0].Target, " in ", results[0].RTT, ", ", len(overrides), " CDN routes for Psiphon")
	}
	config.FrontedMeekDialOverrides = overrides
	// The core numbers its CDN candidates across all its servers: with its own scan on, an
	// override is only tried by the first few dials, whatever server they are for, and the rest
	// go to the scan, which pairs every edge with every server. With it off, each server of a CDN
	// that answered cycles through that CDN's edges, and the scanner, round after round, does the
	// searching. Without an override, the core scans by itself.
	config.FrontedMeekCDNScanUseBuiltInSpec = len(overrides) == 0 && h.edgesWanted()
	// The protocols tried first are drawn from all of them by their rating on this network. The
	// CDN routes that answered rate the protocol that dials over them, the way the scan reached
	// them, until it is rated itself: the core uses the routes for its CDN protocols alone, and
	// left to draw from all its protocols, it gives nearly every candidate to direct dials, which
	// a network that lets only the CDN through drops, one timeout after another, until the
	// search ends (#2703: 0 of 958 dials over the 3 routes).
	var routed []string
	if len(overrides) > 0 {
		routed = cdnRouteProtocols(config.LimitTunnelProtocols)
	}
	first := h.scanner.firstProtocols(network.Name, dialableProtocols(config), func(tunnelProtocol string) rating.Score {
		if slices.Contains(routed, tunnelProtocol) {
			return cdnRoutePrior
		}
		return 0
	})
	// In its aggressive mode (a deep search, see limitSearch) the core draws the protocols of
	// every candidate from the first ones, for the whole attempt and not for its first
	// candidates: the others would never be dialed. It tries every protocol of each server
	// there anyway, so none are first.
	if config.AggressiveEstablishment {
		first = nil
	}
	if len(first) > 0 {
		config.InitialLimitTunnelProtocols = first
		config.InitialLimitTunnelProtocolsCandidateCount = preferredCandidates
	} else {
		config.InitialLimitTunnelProtocols = nil
		config.InitialLimitTunnelProtocolsCandidateCount = 0
	}
	h.scanner.attemptFirst(network.Name, first)
}

// cdnRoutePrior is the rating the scanner's CDN routes give the protocol that dials over them,
// until it is rated on the network: a weight of 4 against 1 for a protocol not rated yet.
const cdnRoutePrior rating.Score = 5

// startScanned starts the tunnel core for an attempt set up by a scan. The protocols tried first
// in an attempt that ends without a tunnel lose a point on the network, as a tunnel that comes up
// gives its protocol one (see edgeScanner.protocolConnected): the next attempts draw by how often
// each got through. An attempt that was stopped (the outbound closing, another network, a deep
// search asked for) did not fail: its protocols had no fair try, and lose nothing.
func (h *Outbound) startScanned() error {
	err := h.psiphon.Start()
	if attemptFailed(err) && h.ctx.Err() == nil && h.scanner != nil {
		h.scanner.firstFailed()
	}
	return err
}

// attemptFailed reports whether err, of the tunnel core's start, is of an attempt the core gave
// up on, and not of one that was stopped.
func attemptFailed(err error) bool {
	return err != nil && !errors.Is(err, context.Canceled)
}

// dialableProtocols are the protocols of config the tunnel core can dial. Its connections go
// through an upstream proxy (see the top of this file), where it leaves out the protocols that do
// not go through one (QUIC, in-proxy). One of them drawn first takes the place of a protocol the
// core can dial, and the core counts its first candidates by the dials it makes: when no server
// has the first protocols that are left, it makes none, for the whole attempt.
func dialableProtocols(config *psiphon.Config) []string {
	if config.UpstreamProxyURL == "" {
		return config.LimitTunnelProtocols
	}
	var dialable []string
	for _, tunnelProtocol := range config.LimitTunnelProtocols {
		if protocol.TunnelProtocolSupportsUpstreamProxy(tunnelProtocol) {
			dialable = append(dialable, tunnelProtocol)
		}
	}
	return dialable
}

// cdnRouteProtocols are those of protocols that dial over the scanner's CDN routes the way the
// scanner reached the edges: fronted meek over the CDN, in TLS on TCP.
func cdnRouteProtocols(protocols []string) []string {
	var routed []string
	for _, tunnelProtocol := range protocols {
		if protocol.TunnelProtocolUsesFrontedMeekCDN(tunnelProtocol) && protocol.TunnelProtocolUsesMeekHTTPS(tunnelProtocol) {
			routed = append(routed, tunnelProtocol)
		}
	}
	return routed
}

// useScanner gives the outbound its scanner: the first hop.
func (h *Outbound) useScanner() {
	h.scanner = newEdgeScanner(h.ctx, h.logger, h.dialer, h.options.Scanner, h.Tag(), h.options.Detour)
	h.scanner.noEdges = !h.edgesWanted()
	h.psiphon.onInfo = h.scanner.onNotice
	if h.dnsRouter != nil {
		dnsRouter := h.dnsRouter
		h.scanner.resolve = func(ctx context.Context, name string) ([]netip.Addr, error) {
			return dnsRouter.Lookup(ctx, name, adapter.DNSQueryOptions{Strategy: C.DomainStrategyIPv4Only})
		}
	}
}

// firstHopByDetour makes Psiphon the first hop when its detour is a direct outbound: the config is
// built again as for no detour (every protocol, the CDN scan), and the scanner runs.
func (h *Outbound) firstHopByDetour() error {
	options := h.options
	options.Detour = ""
	config, err := buildConfig(options, h.establishTimeout, h.Tag())
	if err != nil {
		return err
	}
	config.UpstreamProxyURL = h.psiphon.config.UpstreamProxyURL
	h.psiphon.config = config
	h.logger.Debug("psiphon: the detour is direct: the first hop")
	h.logger.Info("psiphon: ", h.Tag(), ": ", describeConfig(config))
	h.useScanner()
	return nil
}
