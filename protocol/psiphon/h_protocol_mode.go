package psiphon

import (
	"strings"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon"
	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/sagernet/sing-box/hiddify/edgescan"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// protocol_mode limits what the tunnel core tries (see option.PsiphonModeOptions). "auto" keeps
// every protocol of the hop (see applyTunnelProtocols); the others keep a part of them. In-proxy
// (Conduit) relays the tunnel through a volunteer peer over WebRTC, which runs on UDP: the tunnel
// core leaves it out while its connections go through an upstream proxy, so an in-proxy outbound
// has no SOCKS bridge, and binds its sockets to the physical network itself (see deviceBinder).
const (
	protocolModeAuto    = "auto"
	protocolModeDirect  = "direct"
	protocolModeCDN     = "cdn"
	protocolModeInproxy = "inproxy"
)

// protocolMode is the outbound's protocol mode: "inproxy" with a personal compartment ID.
func protocolMode(options option.PsiphonOutboundOptions) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(options.ProtocolMode))
	switch mode {
	case "", protocolModeAuto:
		mode = protocolModeAuto
	case protocolModeDirect, protocolModeCDN, protocolModeInproxy:
	default:
		return "", E.New("psiphon: unknown protocol_mode ", options.ProtocolMode, ": use auto, direct, cdn or inproxy")
	}
	if strings.TrimSpace(options.InproxyPersonalCompartmentID) != "" {
		if mode != protocolModeAuto && mode != protocolModeInproxy {
			return "", E.New("psiphon: inproxy_personal_compartment_id needs protocol_mode inproxy, not ", mode)
		}
		mode = protocolModeInproxy
	}
	if mode == protocolModeInproxy && options.UpstreamProxyURL != "" {
		return "", E.New("psiphon: protocol_mode inproxy cannot go through upstream_proxy_url: in-proxy runs on UDP")
	}
	return mode, nil
}

// usesInproxy reports whether the outbound runs in-proxy (see protocolMode); an invalid mode was
// rejected when the outbound was created.
func usesInproxy(options option.PsiphonOutboundOptions) bool {
	mode, _ := protocolMode(options)
	return mode == protocolModeInproxy
}

// applyProtocolMode limits config to the protocols of mode, from those applyTunnelProtocols left
// (or the config set), and points the OSL fetches at the given root.
func applyProtocolMode(config *psiphon.Config, options option.PsiphonOutboundOptions) error {
	if root := strings.TrimSpace(options.ObfuscatedServerListRootURL); root != "" {
		config.ObfuscatedServerListRootURL = root
		config.ObfuscatedServerListRootURLs = nil
	}
	mode, err := protocolMode(options)
	if err != nil {
		return err
	}
	if mode == protocolModeAuto {
		return nil
	}
	var kept []string
	switch mode {
	case protocolModeInproxy:
		// the in-proxy variant of each protocol of the hop that has one
		for _, tunnelProtocol := range config.LimitTunnelProtocols {
			base := protocol.TunnelProtocolMinusInproxy(tunnelProtocol)
			if protocol.TunnelProtocolIsCompatibleWithInproxy(base) {
				kept = appendOnce(kept, protocol.TunnelProtocolPlusInproxyWebRTC(base))
			}
		}
		one := 1.0
		config.InproxyTunnelProtocolSelectionProbability = &one
		config.InproxyTunnelProtocolPreferProbability = &one
		config.InproxyClientPersonalCompartmentID = strings.TrimSpace(options.InproxyPersonalCompartmentID)
		// the brokers that pair a client with a peer come with the tactics
		config.DisableTactics = false
	case protocolModeDirect:
		for _, tunnelProtocol := range config.LimitTunnelProtocols {
			if !protocol.TunnelProtocolUsesFrontedMeek(tunnelProtocol) && !protocol.TunnelProtocolUsesInproxy(tunnelProtocol) {
				kept = append(kept, tunnelProtocol)
			}
		}
		// the core's own scan of the CDN edges is for fronted protocols alone
		config.FrontedMeekCDNScanUseBuiltInSpec = false
	case protocolModeCDN:
		for _, tunnelProtocol := range config.LimitTunnelProtocols {
			if protocol.TunnelProtocolUsesFrontedMeek(tunnelProtocol) && !protocol.TunnelProtocolUsesInproxy(tunnelProtocol) {
				kept = append(kept, tunnelProtocol)
			}
		}
	}
	if len(kept) == 0 {
		return E.New("psiphon: protocol_mode ", mode, " leaves none of the protocols ", strings.Join(config.LimitTunnelProtocols, ", "))
	}
	config.LimitTunnelProtocols = kept
	return nil
}

func appendOnce(list []string, value string) []string {
	for _, item := range list {
		if item == value {
			return list
		}
	}
	return append(list, value)
}

// checkInproxyFirstHop fails the start of an in-proxy outbound that is not the first hop: its
// WebRTC traffic is UDP to the peer, which a detour cannot carry for the tunnel core.
func (h *Outbound) checkInproxyFirstHop() error {
	if !usesInproxy(h.options) || h.options.Detour == "" || edgescan.Direct(h.ctx, h.options.Detour) {
		return nil
	}
	return E.New("psiphon: protocol_mode inproxy needs Psiphon as the first hop, not behind detour ", h.options.Detour)
}

// startInproxy starts an in-proxy outbound: the tunnel core dials by itself, its sockets bound to
// the physical network, as the SOCKS bridge (TCP only) would leave in-proxy out.
func (h *Outbound) startInproxy() error {
	if err := h.checkInproxyFirstHop(); err != nil {
		return err
	}
	if binder := newDeviceBinder(h.ctx); binder != nil {
		h.psiphon.config.DeviceBinder = binder
	}
	h.logger.Info("psiphon: in-proxy (Conduit) mode, dialing without the SOCKS bridge")
	return nil
}
