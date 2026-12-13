package psiphon

import (
	"strings"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// The mode (option mode, Aether's --psiphon-mode) narrows the tunnel protocols the core tries:
// cdn to fronted meek through a CDN, for a network that lets nothing else out; direct to the
// protocols that do not front, for a network where fronting only wastes the search. It filters
// whatever list the core gets (the default one or the config's own), and turns tactics off: the
// core applies tactics over its config's parameters, and they could bring the other protocols
// back. Aether 2170ce9 is the reason the filter applies on every path: its direct mode still
// offered the fronted protocols without an upstream proxy.

const (
	modeAuto   = "auto"
	modeCDN    = "cdn"
	modeDirect = "direct"
)

// parseMode returns the mode named by value: auto when empty.
func parseMode(value string) (string, error) {
	switch mode := strings.ToLower(strings.TrimSpace(value)); mode {
	case "", modeAuto:
		return modeAuto, nil
	case modeCDN, modeDirect:
		return mode, nil
	default:
		return "", E.New("psiphon: unknown mode ", value, ": auto, cdn or direct")
	}
}

// modeAllows reports whether mode lets the core try tunnelProtocol.
func modeAllows(mode, tunnelProtocol string) bool {
	switch mode {
	case modeCDN:
		return protocol.TunnelProtocolUsesFrontedMeekCDN(tunnelProtocol)
	case modeDirect:
		return !frontedProtocol(tunnelProtocol)
	}
	return true
}

// applyMode narrows the config's protocols to the mode, with tactics off. In cdn mode the core's
// own CDN scan is on, also behind another proxy, where the scanner does not run: without it, or
// the scanner's routes, the core drops its CDN protocols, and none would be left. In direct mode
// it is off: no protocol would use it.
func applyMode(config *psiphon.Config, options option.PsiphonOutboundOptions) error {
	mode, err := parseMode(options.Mode)
	if err != nil || mode == modeAuto {
		return err
	}
	var kept []string
	for _, tunnelProtocol := range config.LimitTunnelProtocols {
		if modeAllows(mode, tunnelProtocol) {
			kept = append(kept, tunnelProtocol)
		}
	}
	if len(kept) == 0 {
		return E.New("psiphon: mode ", mode, " leaves none of the tunnel protocols ", strings.Join(config.LimitTunnelProtocols, ","))
	}
	config.LimitTunnelProtocols = kept
	config.DisableTactics = true
	switch mode {
	case modeCDN:
		config.FrontedMeekCDNScanUseBuiltInSpec = true
		if options.Scanner != nil && len(options.Scanner.Sets) > 0 {
			config.FrontedMeekCDNScanBuiltInSets = options.Scanner.Sets
		}
	case modeDirect:
		config.FrontedMeekCDNScanUseBuiltInSpec = false
		config.FrontedMeekCDNScanBuiltInSets = nil
		config.FrontedMeekDialOverrides = nil
	}
	return nil
}

// edgesWanted reports whether the outbound's protocols front through CDN edges, which the scanner
// looks for and the core's own CDN scan walks: not in direct mode.
func (h *Outbound) edgesWanted() bool {
	mode, _ := parseMode(h.options.Mode) // checked by buildConfig
	return mode != modeDirect
}
