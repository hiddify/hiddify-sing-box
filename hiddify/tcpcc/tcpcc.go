// Package tcpcc chooses the congestion control of TCP sockets. The system's own (Cubic, nearly everywhere) takes each
// lost packet for congestion: with 2 % of the packets lost it sends 1 Mbit/s on a line of 100, and BBR 90. So sockets
// use BBR where the system has it: on Linux and Android, without root when BBR is loaded, and with root the kernel
// loads it; on Windows 11 without an administrator. Apple's systems have none.
package tcpcc

import (
	"net/netip"
	"strings"
	"syscall"

	"github.com/sagernet/sing/common/control"
)

const (
	Default = "bbr"
	System  = "system" // leaves the system's
)

// Control sets algorithm on each TCP socket; Default, where there is one, when it is empty. A socket to or on this
// machine itself keeps the system's: nothing is lost there, and BBR costs more. Where that is much (slowInside), so
// does, unless algorithm names one, a listener on all addresses, whose connections are mostly of this machine, and a
// socket to a private address, which may be this machine's own or a virtual machine on it.
func Control(algorithm string) control.Func {
	if algorithm == System {
		return nil
	}
	return func(network, address string, conn syscall.RawConn) error {
		if !strings.HasPrefix(network, "tcp") {
			return nil
		}
		target, err := netip.ParseAddrPort(address)
		ip := target.Addr().Unmap()
		if err == nil && ip.IsLoopback() || slowInside && algorithm == "" && maybeInside(ip) {
			return nil
		}
		if algorithm == "" {
			_ = set(conn, Default) // the system may not have it
			return nil
		}
		return set(conn, algorithm)
	}
}

// maybeInside: ip is not valid for ":port", a listener on all addresses.
func maybeInside(ip netip.Addr) bool {
	return !ip.IsValid() || ip.IsUnspecified() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
}
