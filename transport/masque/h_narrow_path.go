package masque

import (
	"context"
	"encoding/binary"
	"sync/atomic"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
)

// Over HTTP/3, WARP puts a TCP segment into the tunnel only when the segment and 53 bytes fit the
// UDP payload it has measured on the path to the client. Over IPv4 it lowers the segments of the
// server to fit; over IPv6 not below 1280 bytes. So on a path narrower than 1361 bytes (mobile
// networks, a VPN below) the full-size segments vanished, and downloads over IPv6 hung after the
// first bytes. The size a server sends is the MSS of the client's SYN: until the path has brought a
// datagram that carries a full-size segment, that MSS is lowered to what fits every path WARP opens
// a tunnel on. From Leadaxe/sing-box-lx SPEC 197.
const (
	warpOverhead       = 53   // what WARP keeps free in a UDP payload next to a segment
	warpInitialPayload = 1200 // the UDP payload WARP starts its measurement with
	narrowMSS          = warpInitialPayload - warpOverhead - header.IPv6MinimumSize - header.TCPMinimumSize
	wideDatagram       = header.IPv6MinimumMTU + warpOverhead
	// wideDatagrams have to arrive. They are WARP's own probes of the path, there within a second or
	// so; the acknowledgement of a single one may have been lost, and WARP then stays below it.
	wideDatagrams = 2
)

// pathWidthKey carries the *pathWidth of a connect to ConnectTunnel.
type pathWidthKey struct{}

// pathWidth knows whether the path of an HTTP/3 connection has carried full-size segments; nil,
// for HTTP/2, never lowers anything.
type pathWidth struct {
	conn atomic.Pointer[quic.Conn]
}

func measurePath(ctx context.Context, conn *quic.Conn) {
	if path, _ := ctx.Value(pathWidthKey{}).(*pathWidth); path != nil {
		conn.CountDatagrams(wideDatagram)
		path.conn.Store(conn)
	}
}

// moved forgets what the path before a handoff carried.
func (p *pathWidth) moved() {
	if p == nil {
		return
	}
	if conn := p.conn.Load(); conn != nil {
		conn.CountDatagrams(wideDatagram)
	}
}

// fit lowers the MSS of a packet that goes into the tunnel, in place, while the path is narrow.
func (p *pathWidth) fit(packet []byte) {
	if p == nil {
		return
	}
	if conn := p.conn.Load(); conn != nil && conn.DatagramsCounted() < wideDatagrams {
		lowerIPv6MSS(packet, narrowMSS)
	}
}

// lowerIPv6MSS replaces an MSS above limit in a TCP SYN or SYN-ACK over IPv6, in place, and
// reports whether it did. Every other packet stays as it is, broken ones too.
func lowerIPv6MSS(packet []byte, limit uint16) bool {
	if header.IPVersion(packet) != header.IPv6Version || len(packet) < header.IPv6MinimumSize+header.TCPMinimumSize {
		return false
	}
	ipHeader := header.IPv6(packet)
	if ipHeader.NextHeader() != uint8(header.TCPProtocolNumber) {
		return false
	}
	end := header.IPv6MinimumSize + int(ipHeader.PayloadLength())
	if end < header.IPv6MinimumSize+header.TCPMinimumSize || end > len(packet) {
		return false
	}
	segment := header.TCP(packet[header.IPv6MinimumSize:end])
	if !segment.Flags().Contains(header.TCPFlagSyn) {
		return false
	}
	if length := int(segment.DataOffset()); length < header.TCPMinimumSize || length > len(segment) {
		return false
	}
	mss := findMSS(segment.Options())
	if mss == nil || binary.BigEndian.Uint16(mss) <= limit {
		return false
	}
	binary.BigEndian.PutUint16(mss, limit)
	// computed anew: a SYN of a device with checksum offload may not have a full one
	segment.SetChecksum(0)
	sum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, packet[8:24], packet[24:40], uint16(len(segment)))
	segment.SetChecksum(^checksum.Checksum(segment, sum))
	return true
}

// findMSS is the value of the MSS option, nil without one or when a length is broken.
func findMSS(options []byte) []byte {
	for len(options) > 0 {
		switch options[0] {
		case header.TCPOptionEOL:
			return nil
		case header.TCPOptionNOP:
			options = options[1:]
			continue
		}
		if len(options) < 2 {
			return nil
		}
		length := int(options[1])
		if length < 2 || length > len(options) {
			return nil
		}
		if options[0] == header.TCPOptionMSS {
			if length != header.TCPOptionMSSLength {
				return nil
			}
			return options[2:length]
		}
		options = options[length:]
	}
	return nil
}
