// Package tcpreset opens a TCP connection that a filter on the way takes for a closed one, as
// sockopt.tcpReset of GFW-knocker's Xray-core does.
//
// Two sockets with the same addresses and ports connect at the same time, with the same sequence
// number, so the server sees one connection. One of them is then closed with a reset. The reset does not
// count for the server: with the method "ttl" it dies on the way, after the filter, and with "seq" its
// sequence number is not the one the server expects. The other socket is the connection. The two begin
// within microseconds of each other and wait for the answer that the server repeats after a second, so a
// connection takes more than a second to open, and several attempts run at the same time.
//
// It needs no root, only Linux 5.7 or later (Android 12 and later with such a kernel) and IPv4. Windows does it in
// another way, and needs the Npcap driver: see reset_windows.go.
//
// Ported from https://github.com/GFW-knocker/Xray-core (transport/internet/tcpreset*.go and hops.go at
// 282c0e195e9c, and tcpreset_windows.go at 95a8ed951851, Mozilla Public License 2.0). Changes: the sockets get the controls of the caller's
// net.Dialer, except its binding to an interface, which has to wait; a socket whose usual route is not
// the one of the dialer (a TUN is up) is refused; the logs go through sing-box's logger.
package tcpreset

import (
	"context"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/hiddify/decoy222"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	// MethodTTL sends the reset with a TTL too small to reach the server.
	MethodTTL = "ttl"
	// MethodSeq sends it with a sequence number the server does not take.
	MethodSeq = "seq"
)

// Options is how to open the connections.
type Options struct {
	Method string
	// TTL is that of the reset for MethodTTL, 0 to measure it.
	TTL int
	// Strict fails in place of opening a usual connection.
	Strict bool
	// KeepAlive is the time between keep-alives. A filter that forgot the connection may drop what the
	// server sends until the client sends something.
	KeepAlive time.Duration
}

// DialContext connects to address, an IP address and port, with the settings of dialer. When that can
// not be done in this way, it is dialer's usual connection, or an error if strict.
func (o *Options) DialContext(ctx context.Context, dialer net.Dialer, network, address string) (net.Conn, error) {
	conn, err := o.dial(ctx, dialer, address)
	if err == nil {
		return conn, nil
	}
	if o.Strict || ctx.Err() != nil {
		return nil, E.Cause(err, "tcp-reset")
	}
	decoy222.LoggerOf(ctx).WarnContext(ctx, "tcp-reset: a usual connection to ", address, ": ", err)
	return dialer.DialContext(ctx, network, address)
}

// remoteOf returns the IPv4 address of address.
func remoteOf(address string) (netip.AddrPort, error) {
	remote, err := netip.ParseAddrPort(address)
	if err != nil {
		return remote, err
	}
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	if !remote.Addr().Is4() {
		return remote, E.New("only for IPv4")
	}
	return remote, nil
}

// unboundSocket is a socket that must not be bound to an interface yet.
type unboundSocket interface {
	leaveUnbound()
}

// BindControl is bind, a control that binds a socket to an interface, except for the sockets of this
// package that are bound later: without root, a socket can be bound only once.
func BindControl(bind control.Func) control.Func {
	return func(network, address string, conn syscall.RawConn) error {
		if _, unbound := conn.(unboundSocket); unbound {
			return nil
		}
		return bind(network, address, conn)
	}
}
