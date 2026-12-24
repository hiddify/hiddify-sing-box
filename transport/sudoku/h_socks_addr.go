package sudoku

import (
	"encoding/binary"
	"net"
	"strconv"
)

const (
	atypIPv4       = 0x01
	atypDomainName = 0x03
	atypIPv6       = 0x04

	// maxAddrLen is the longest encoded address: type, length, a domain of 255 bytes and the port.
	maxAddrLen = 1 + 1 + 255 + 2
)

// socksAddr is a destination in the SOCKS5 encoding, as it is on the wire.
type socksAddr []byte

// splitAddr returns the address at the start of b, or nil when b does not hold a whole one.
func splitAddr(b []byte) socksAddr {
	if len(b) < 2 {
		return nil
	}
	length := 0
	switch b[0] {
	case atypIPv4:
		length = 1 + net.IPv4len + 2
	case atypIPv6:
		length = 1 + net.IPv6len + 2
	case atypDomainName:
		length = 1 + 1 + int(b[1]) + 2
	}
	if length == 0 || len(b) < length {
		return nil
	}
	return b[:length]
}

func (a socksAddr) String() string {
	port := strconv.Itoa(int(binary.BigEndian.Uint16(a[len(a)-2:])))
	if a[0] == atypDomainName {
		return net.JoinHostPort(string(a[2:len(a)-2]), port)
	}
	return net.JoinHostPort(net.IP(a[1:len(a)-2]).String(), port)
}
