package psiphon

import (
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/sagernet/sing-box/option"
)

// protocol_mode direct and cdn (see h_protocol_mode.go) narrow the tunnel protocols the core tries,
// as Aether's --psiphon-mode does. Two lessons of Aether come with them here: the core applies its
// tactics over the config's parameters, and they could bring the other protocols back, so both
// modes turn tactics off (Aether 2170ce9: its direct mode still offered fronted protocols); and cdn
// needs the core's own CDN scan, also behind another proxy where the scanner does not run, while
// direct uses no CDN edge at all.

// applyModeTactics completes applyProtocolMode for direct and cdn: tactics off, and the core's
// CDN scan on for cdn and off for direct. In-proxy keeps its tactics: its brokers come with them.
func applyModeTactics(config *psiphon.Config, options option.PsiphonOutboundOptions) {
	mode, err := protocolMode(options)
	if err != nil {
		return // applyProtocolMode failed the config
	}
	switch mode {
	case protocolModeCDN:
		config.DisableTactics = true
		config.FrontedMeekCDNScanUseBuiltInSpec = true
		if options.Scanner != nil && len(options.Scanner.Sets) > 0 {
			config.FrontedMeekCDNScanBuiltInSets = options.Scanner.Sets
		}
	case protocolModeDirect:
		config.DisableTactics = true
		config.FrontedMeekCDNScanUseBuiltInSpec = false
		config.FrontedMeekCDNScanBuiltInSets = nil
		config.FrontedMeekDialOverrides = nil
	}
}

// edgesWanted reports whether the outbound's protocols front through CDN edges, which the scanner
// looks for and the core's own CDN scan walks: not in protocol_mode direct.
func (h *Outbound) edgesWanted() bool {
	mode, _ := protocolMode(h.options) // checked by buildConfig
	return mode != protocolModeDirect
}
