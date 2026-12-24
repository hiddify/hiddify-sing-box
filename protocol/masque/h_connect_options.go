package masque

import (
	"context"
	"net/url"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// ValidateConnectOptions fails a MASQUE config whose connect settings cannot work (server names,
// opener, data check, handoff), so that it fails when it loads: the masque outbound checks its own, and
// the warp endpoint can check its masque block with it.
func ValidateConnectOptions(options option.MASQUEOutboundOptions) error {
	return validateConnectOptions(options)
}

func validateConnectOptions(options option.MASQUEOutboundOptions) error {
	if err := validateServerNames(options); err != nil {
		return err
	}
	if _, err := tunnelOpener(options); err != nil {
		return err
	}
	if _, err := dataCheckOptions(options); err != nil {
		return err
	}
	if err := validateHandoff(options); err != nil {
		return err
	}
	return nil
}

// validateHandoff fails a handshake_detour that cannot work: over HTTP/2 only, where TCP cannot
// move, or with a negative time.
func validateHandoff(options option.MASQUEOutboundOptions) error {
	if options.HandshakeDetour == "" {
		return nil
	}
	if mode, err := tunnelMode(options); err == nil && mode == masque.ModeHTTP2 {
		return E.New(`masque: handshake_detour moves an HTTP/3 connection to this line, and TCP cannot move: it does not work with vhttp "h2" (or use_http2); use vhttp "h3"`)
	}
	if options.HandshakeDetourTimeout < 0 || options.HandoffTimeout < 0 || options.HandoffTry < 0 {
		return E.New("masque: handshake_detour_timeout, handoff_timeout and handoff_try cannot be negative")
	}
	return nil
}

// tunnelHandoff is the handoff of options' HTTP/3 connections (off without handshake_detour);
// the detour is looked up at each connect, so it may start after the tunnel.
func tunnelHandoff(ctx context.Context, logger log.ContextLogger, options option.MASQUEOutboundOptions) masque.HandoffOptions {
	detourTag := options.HandshakeDetour
	if detourTag == "" {
		return masque.HandoffOptions{}
	}
	if mode, _ := tunnelMode(options); mode == masque.ModeAuto {
		logger.WarnContext(ctx, `MASQUE: with vhttp "auto", only an HTTP/3 connection makes its handshake through `, detourTag, `; one over HTTP/2 leaves from this line. Set vhttp "h3" to always use it`)
	}
	return masque.HandoffOptions{
		Detour: func(context.Context) (N.Dialer, error) {
			return handshakeDetour(ctx, detourTag)
		},
		DetourName:       detourTag,
		HandshakeTimeout: options.HandshakeDetourTimeout.Build(),
		Timeout:          options.HandoffTimeout.Build(),
		Try:              options.HandoffTry.Build(),
		Settle:           options.HandoffSettle.Build(),
	}
}

// handshakeDetour is the outbound or endpoint tag, which has to carry UDP.
func handshakeDetour(ctx context.Context, tag string) (N.Dialer, error) {
	manager := service.FromContext[adapter.OutboundManager](ctx)
	if manager == nil {
		return nil, E.New("handshake_detour: no outbound manager")
	}
	detour, loaded := manager.Outbound(tag)
	if !loaded {
		return nil, E.New("handshake_detour: outbound not found: ", tag)
	}
	if !common.Contains(detour.Network(), N.NetworkUDP) {
		return nil, E.New("handshake_detour: outbound ", tag, " (", detour.Type(), ") does not carry UDP, which the HTTP/3 handshake needs")
	}
	return detour, nil
}

// tunnelOpener is the opener of options' HTTP/3 connections and probes.
func tunnelOpener(options option.MASQUEOutboundOptions) (masque.Opener, error) {
	return masque.ParseOpener(options.Opener, options.OpenerWait.Build(), options.OpenerRefresh.Build())
}

// dataCheckOptions are the settings of options' data check, with the defaults filled in; off
// without data_check.enabled.
func dataCheckOptions(options option.MASQUEOutboundOptions) (masque.DataCheckOptions, error) {
	check := options.DataCheck
	if check == nil || !check.Enabled {
		return masque.DataCheckOptions{}, nil
	}
	result := masque.DataCheckOptions{
		Enabled:   true,
		Timeout:   check.Timeout.Build(),
		Answers:   check.Answers,
		Resend:    check.Resend.Build(),
		Resolvers: check.Resolvers,

		Download:     max(check.Download, 0),
		DownloadURLs: check.DownloadURLs,
		DownloadIdle: check.DownloadIdle.Build(),
	}
	if check.Download == 0 {
		result.Download = masque.DefaultDataCheckDownload
	}
	if result.DownloadIdle == 0 {
		result.DownloadIdle = masque.DefaultDataCheckDownloadIdle
	}
	if result.Timeout == 0 {
		result.Timeout = masque.DefaultDataCheckTimeout
	}
	if result.Answers == 0 {
		result.Answers = masque.DefaultDataCheckAnswers
	}
	if result.Resend == 0 {
		result.Resend = masque.DefaultDataCheckResend
	}
	if result.Timeout < 0 || result.Answers < 0 || result.Resend < 0 || result.DownloadIdle < 0 {
		return masque.DataCheckOptions{}, E.New("masque: data_check: timeout, answers, resend and download_idle cannot be negative")
	}
	for _, resolver := range result.Resolvers {
		if !resolver.IsValid() {
			return masque.DataCheckOptions{}, E.New("masque: data_check: a resolver is no IP address")
		}
	}
	for _, downloadURL := range result.DownloadURLs {
		if parsed, err := url.Parse(downloadURL); err != nil || parsed.Scheme != "http" && parsed.Scheme != "https" || parsed.Host == "" {
			return masque.DataCheckOptions{}, E.New("masque: data_check: download_urls: not an http or https URL: ", downloadURL)
		}
	}
	return result, nil
}

// stallTimeout is the stall timeout of options' connections, 0 when off. A tunnel of the warp endpoint has
// one by default, see NewWARPOutbound.
func stallTimeout(options option.MASQUEOutboundOptions) time.Duration {
	return max(options.StallTimeout.Build(), 0)
}
