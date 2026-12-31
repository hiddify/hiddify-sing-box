package dialer

import (
	"context"
	"net"

	"github.com/sagernet/sing-box/hiddify/decoy222"
	"github.com/sagernet/sing-box/hiddify/finalmask"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

// H: the final mask tcp-reset (package tcpreset) is about how a socket is opened, so the default dialer
// does it. A connection through a detour has no socket of its own, and stays as it is.

// hSetTCPReset gives dialer the tcp-reset of masks.
func hSetTCPReset(dialer N.Dialer, masks *finalmask.Masks, options option.DialerOptions) error {
	reset := masks.TCPReset()
	defaultDialer, isDefault := dialer.(*DefaultDialer)
	if reset == nil || !isDefault {
		return nil
	}
	if options.TCPMultiPath {
		return E.New("the final mask tcp-reset is not compatible with `tcp_multi_path`")
	}
	if options.NetNs != "" {
		return E.New("the final mask tcp-reset is not compatible with `netns`")
	}
	defaultDialer.hReset = reset
	defaultDialer.hSpread = nil // it opens sockets of its own
	return nil
}

// hDial is dialer.DialContext, with the tcp-reset for the TCP connections that carry data.
func (d *DefaultDialer) hDial(ctx context.Context, dialer net.Dialer, network, address string) (net.Conn, error) {
	if d.hReset == nil || N.NetworkName(network) != N.NetworkTCP || decoy222.IsProbe(ctx) {
		return dialer.DialContext(ctx, network, address)
	}
	return d.hReset.DialContext(ctx, dialer, network, address)
}
