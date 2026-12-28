//go:build unix

package decoy222

import (
	"syscall"

	"golang.org/x/sys/unix"
)

func ttlSockopt(ipv6 bool) (level, opt int) {
	if ipv6 {
		return unix.IPPROTO_IPV6, unix.IPV6_UNICAST_HOPS
	}
	return unix.IPPROTO_IP, unix.IP_TTL
}

func getSocketTTL(raw syscall.RawConn, ipv6 bool) (ttl int, err error) {
	level, opt := ttlSockopt(ipv6)
	if cerr := raw.Control(func(fd uintptr) { ttl, err = unix.GetsockoptInt(int(fd), level, opt) }); cerr != nil {
		return 0, cerr
	}
	return ttl, err
}

func setSocketTTL(raw syscall.RawConn, ipv6 bool, ttl int) (err error) {
	level, opt := ttlSockopt(ipv6)
	if cerr := raw.Control(func(fd uintptr) { err = unix.SetsockoptInt(int(fd), level, opt, ttl) }); cerr != nil {
		return cerr
	}
	return err
}
