package masque

import (
	"encoding/binary"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
)

// smallestPacketRoom is a packet that fits in one QUIC datagram of the smallest QUIC packet, 1200
// bytes, with the overheads of QUIC (up to 45 bytes with a connection ID of 20) and CONNECT-IP.
const smallestPacketRoom = 1150

// lowerTooLarge makes the "fragmentation needed" that connect-ip-go answers a too large IPv4 packet
// with name a size that fits. It always names 1280, the tunnel's own MTU: TCP sent the same size
// again and the upload never went on where QUIC packets stay small (udp_initial_packet_size, a path
// that takes no larger ones), and waited for path MTU discovery elsewhere. IPv6 has no smaller MTU.
func lowerTooLarge(icmp []byte) {
	const typeOffset = header.IPv4MinimumSize
	if len(icmp) < typeOffset+header.ICMPv4MinimumSize || icmp[0] != 0x45 || icmp[9] != byte(header.ICMPv4ProtocolNumber) {
		return
	}
	message := icmp[typeOffset:]
	if message[0] != byte(header.ICMPv4DstUnreachable) || message[1] != byte(header.ICMPv4FragmentationNeeded) ||
		binary.BigEndian.Uint16(message[6:]) <= smallestPacketRoom {
		return
	}
	binary.BigEndian.PutUint16(message[6:], smallestPacketRoom)
	message[2], message[3] = 0, 0
	binary.BigEndian.PutUint16(message[2:], ^checksum.Checksum(message, 0))
}
