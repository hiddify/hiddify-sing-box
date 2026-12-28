package decoy222

import (
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

func ttlSockopt(ipv6 bool) (level, opt int) {
	if ipv6 {
		return syscall.IPPROTO_IPV6, syscall.IPV6_UNICAST_HOPS
	}
	return syscall.IPPROTO_IP, syscall.IP_TTL
}

func getSocketTTL(raw syscall.RawConn, ipv6 bool) (ttl int, err error) {
	level, opt := ttlSockopt(ipv6)
	if cerr := raw.Control(func(fd uintptr) { ttl, err = windows.GetsockoptInt(windows.Handle(fd), level, opt) }); cerr != nil {
		return 0, cerr
	}
	return ttl, err
}

func setSocketTTL(raw syscall.RawConn, ipv6 bool, ttl int) (err error) {
	level, opt := ttlSockopt(ipv6)
	if cerr := raw.Control(func(fd uintptr) { err = windows.SetsockoptInt(windows.Handle(fd), level, opt, ttl) }); cerr != nil {
		return cerr
	}
	return err
}

// waitWritten gives the first write 1 ms to leave the socket and reports whether it has, true
// when that can not be told.
func waitWritten(raw syscall.RawConn) bool {
	time.Sleep(time.Millisecond)
	info := connInfo(raw)
	return info == nil || info.BytesOut-uint64(info.BytesRetrans) > 0
}
