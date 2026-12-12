//go:build !windows

package psiphon

import "syscall"

// socketNetwork is the family of a socket, as the control functions name it: on macOS the bound
// interface is set per family.
func socketNetwork(fd int) string {
	address, err := syscall.Getsockname(fd)
	if err != nil {
		return ""
	}
	if _, isIPv6 := address.(*syscall.SockaddrInet6); isIPv6 {
		return "ip6"
	}
	return "ip4"
}
