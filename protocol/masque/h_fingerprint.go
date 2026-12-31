package masque

import (
	"context"

	"github.com/sagernet/sing-box/hiddify/finalmask"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	"github.com/sagernet/sing/common/logger"
)

// tcpMaskFingerprint is the TLS options of a tunnel whose finalmask may have a ghost, which hides the server name only in
// the ClientHello of a browser: without a fingerprint it gets Chrome's. The TCP masks and the fingerprint are for HTTP/2.
func tcpMaskFingerprint(ctx context.Context, logger logger.ContextLogger, options option.MASQUEOutboundOptions) option.MASQUEOutboundTLSOptions {
	tlsOptions := options.MASQUEOutboundTLSOptions
	if tlsOptions.TLSFingerprint() == "" && finalmask.HasGhost(options.FinalMask) {
		tlsOptions.UTLS = &option.OutboundUTLSOptions{Enabled: true, Fingerprint: "chrome"}
	}
	if mode, err := tunnelMode(options); err == nil && mode == masque.ModeHTTP3 {
		if tlsOptions.TLSFingerprint() != "" {
			logger.WarnContext(ctx, "masque: the TLS fingerprint has no effect over HTTP/3")
		}
		if options.FinalMask != nil && len(options.FinalMask.TCP) > 0 {
			logger.WarnContext(ctx, "masque: the tcp masks of finalmask have no effect over HTTP/3")
		}
	}
	return tlsOptions
}
