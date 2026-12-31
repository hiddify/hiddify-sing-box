//go:build linux || windows

package tcpreset

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// Supported tells whether this system can do it; the kernel may still be too old.
const Supported = true

const resetTimeout = 9 * time.Second

// resetRoute is where the connections to a server leave from.
type resetRoute struct {
	dialer net.Dialer
	local  netip.Addr
	device string
	remote netip.AddrPort
}

// errSystem is for what another round doesn't change.
var errSystem = errors.New("the system refuses it")

func (o *Options) dial(ctx context.Context, dialer net.Dialer, address string) (net.Conn, error) {
	remote, err := remoteOf(address)
	if err != nil {
		return nil, err
	}
	if err := resetSupported(); err != nil {
		return nil, E.Cause(err, "not supported on this system")
	}
	ctx, cancel := context.WithTimeout(ctx, resetTimeout)
	defer cancel()
	route := &resetRoute{dialer: dialer, remote: remote}
	if err := route.find(); err != nil {
		return nil, E.Cause(err, "find the route")
	}

	auto := o.Method == MethodTTL && o.TTL == 0
	var distance *hops
	ttl := o.TTL
	if auto {
		distance = hopsTo(route)
		count, err := distance.get(ctx, func(ctx context.Context, ttl int) bool { return probe(ctx, dialer, remote, ttl) })
		if err != nil {
			return nil, err
		}
		ttl = count - 1
	}

	conn, err := route.connect(ctx, ttl, auto, o)
	if err != nil && auto {
		distance.renew()
	}
	return conn, err
}

func (o *Options) keepAlive() net.KeepAliveConfig {
	return net.KeepAliveConfig{Enable: true, Idle: o.KeepAlive, Interval: o.KeepAlive, Count: -1}
}
