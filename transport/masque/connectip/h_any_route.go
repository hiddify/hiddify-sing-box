package connectip

import (
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

// SetAllowAnyRoute is [Conn.SetAllowAnyRoute] from the start of the connection: a server may send
// its first capsules together with its answer, before the caller has the Conn.
func (r *Request) SetAllowAnyRoute(allow bool) { r.hAllowAny = allow }

// hCheckHeader is all that is asked of a packet with SetAllowAnyRoute: that it is an IP packet.
//
// The source also checks the length fields, the checksum, the IPv6 extension headers and what an
// ICMP error quotes, and drops the packet when they are wrong or name an address outside the
// tunnel. With this peer no address or route is known, so every ICMP error would be dropped over
// HTTP/2, and a packet whose checksum was left to the network card would not go out. The packets
// pass a netstack on the way, which checks them itself.
func hCheckHeader(b []byte) error {
	if len(b) == 0 {
		return errors.New("connect-ip: empty packet")
	}
	switch v := ipVersion(b); v {
	case 4:
		if headerLen := int(b[0]&0x0f) * 4; headerLen < ipv4.HeaderLen || headerLen > len(b) {
			return errors.New("connect-ip: IPv4 packet too short")
		}
	case 6:
		if len(b) < ipv6.HeaderLen {
			return errors.New("connect-ip: IPv6 packet too short")
		}
	default:
		return fmt.Errorf("connect-ip: unknown IP version: %d", v)
	}
	return nil
}

// lowerHopLimit takes one from the TTL or hop limit of a packet and updates its IPv4 checksum.
func lowerHopLimit(b []byte) error {
	switch ipVersion(b) {
	case 4:
		if b[8] <= 1 {
			return fmt.Errorf("connect-ip: datagram TTL too small: %d", b[8])
		}
		b[8]--
		headerLen := int(b[0]&0x0f) * 4
		binary.BigEndian.PutUint16(b[10:12], calculateIPv4Checksum(b[:headerLen]))
	case 6:
		if b[7] <= 1 {
			return fmt.Errorf("connect-ip: datagram Hop Limit too small: %d", b[7])
		}
		b[7]--
	}
	return nil
}
