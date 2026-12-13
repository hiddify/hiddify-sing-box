package warp

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// The keepalive of the WireGuard or AmneziaWG peer is persistent_keepalive_interval, 25 seconds
// without it, as the WARP apps use. A mobile carrier's NAT may forget a UDP flow sooner, so it can
// be lowered. It cannot go above maxWARPKeepalive: WARP counts as ready only while its last
// handshake is younger than staleHandshake, and WireGuard renews the handshake only when it sends,
// at least rekeyAfterTime after the last one. With a keepalive of K seconds the handshake is at
// most rekeyAfterTime + K old (plus its round trip), so K must stay well under
// staleHandshake - rekeyAfterTime.
const (
	rekeyAfterTime   = 120 * time.Second // WireGuard's REKEY_AFTER_TIME
	handshakeSlack   = 10 * time.Second  // for the handshake's round trip and retries
	maxWARPKeepalive = uint16((staleHandshake - rekeyAfterTime - handshakeSlack) / time.Second)
)

// warpKeepaliveOf is the peer keepalive of options, in seconds.
func warpKeepaliveOf(options option.WARPEndpointOptions) uint16 {
	switch interval := options.PersistentKeepaliveInterval; {
	case interval == 0:
		return warpKeepalive
	case interval > maxWARPKeepalive:
		return maxWARPKeepalive
	default:
		return interval
	}
}

// checkKeepalive warns when persistent_keepalive_interval is lowered to maxWARPKeepalive.
func checkKeepalive(ctx context.Context, logger log.ContextLogger, options *option.WARPEndpointOptions) {
	if options.PersistentKeepaliveInterval > maxWARPKeepalive {
		logger.WarnContext(ctx, "WARP: persistent_keepalive_interval ", options.PersistentKeepaliveInterval, " is above ", maxWARPKeepalive, " seconds, which keeps the handshake fresh for the ready check; using ", maxWARPKeepalive)
	}
}

// checkPeerOptions checks the options of how the peer is reached: peer_outside_ranges, nat64 and
// persistent_keepalive_interval, and the scanner block.
func checkPeerOptions(ctx context.Context, logger log.ContextLogger, mode string, options *option.WARPEndpointOptions) error {
	if _, err := peerOutsideRangesMode(options); err != nil {
		return err
	}
	if err := options.Scanner.Check(); err != nil {
		return E.Cause(err, "warp")
	}
	if err := checkNAT64(ctx, logger, mode, options); err != nil {
		return err
	}
	checkKeepalive(ctx, logger, options)
	return nil
}
