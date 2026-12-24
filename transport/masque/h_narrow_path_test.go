package masque

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"

	"github.com/stretchr/testify/require"
)

var (
	hMSSSource      = netip.MustParseAddr("2606:4700:110::2")
	hMSSDestination = netip.MustParseAddr("2001:db8::1")
)

func hTCP6Checksum(packet []byte) uint16 {
	segment := bytes.Clone(packet[header.IPv6MinimumSize:])
	header.TCP(segment).SetChecksum(0)
	return ^checksum.Checksum(segment, header.PseudoHeaderChecksum(header.TCPProtocolNumber,
		hMSSSource.AsSlice(), hMSSDestination.AsSlice(), uint16(len(segment))))
}

func hTCP6(flags header.TCPFlags, options []byte) []byte {
	for len(options)%4 != 0 {
		options = append(options, header.TCPOptionEOL)
	}
	packet := make([]byte, header.IPv6MinimumSize+header.TCPMinimumSize+len(options))
	header.IPv6(packet).Encode(&header.IPv6Fields{
		PayloadLength: uint16(header.TCPMinimumSize + len(options)), TransportProtocol: header.TCPProtocolNumber,
		HopLimit: 64, SrcAddr: hMSSSource, DstAddr: hMSSDestination,
	})
	segment := header.TCP(packet[header.IPv6MinimumSize:])
	segment.Encode(&header.TCPFields{
		SrcPort: 40000, DstPort: 443, SeqNum: 1, DataOffset: uint8(header.TCPMinimumSize + len(options)),
		Flags: flags, WindowSize: 65535,
	})
	copy(segment[header.TCPMinimumSize:], options)
	segment.SetChecksum(hTCP6Checksum(packet))
	return packet
}

// Only an MSS above the limit in a SYN changes, with the checksum; broken packets stay as they are.
func TestH_LowerIPv6MSS(t *testing.T) {
	require.EqualValues(t, 1087, narrowMSS)
	require.EqualValues(t, 1333, wideDatagram)
	mss := func(value uint16) []byte { return []byte{header.TCPOptionMSS, 4, byte(value >> 8), byte(value)} }
	const options = header.IPv6MinimumSize + header.TCPMinimumSize
	for _, before := range [][]byte{nil, {header.TCPOptionNOP}, {254, 6, 2, 4, 5, 180}} {
		for _, flags := range []header.TCPFlags{header.TCPFlagSyn, header.TCPFlagSyn | header.TCPFlagAck} {
			packet := hTCP6(flags, append(bytes.Clone(before), mss(1220)...))
			want := bytes.Clone(packet)
			binary.BigEndian.PutUint16(want[options+len(before)+2:], narrowMSS)
			header.TCP(want[header.IPv6MinimumSize:]).SetChecksum(hTCP6Checksum(want))
			require.True(t, lowerIPv6MSS(packet, narrowMSS))
			require.Equal(t, want, packet)
		}
	}
	syn := hTCP6(header.TCPFlagSyn, mss(1220))
	edit := func(change func(packet []byte)) []byte {
		packet := bytes.Clone(syn)
		change(packet)
		return packet
	}
	unchanged := map[string][]byte{
		"smaller":        hTCP6(header.TCPFlagSyn, mss(1087)),
		"not a SYN":      hTCP6(header.TCPFlagAck, mss(1220)),
		"no MSS":         hTCP6(header.TCPFlagSyn, nil),
		"after the end":  hTCP6(header.TCPFlagSyn, append([]byte{header.TCPOptionEOL}, mss(1220)...)),
		"broken option":  hTCP6(header.TCPFlagSyn, append([]byte{header.TCPOptionTS, 0}, mss(1220)...)),
		"long option":    hTCP6(header.TCPFlagSyn, []byte{header.TCPOptionTS, 10, 0, 0}),
		"UDP":            edit(func(p []byte) { p[6] = 17 }),
		"IPv4":           edit(func(p []byte) { p[0] = 0x45 }),
		"length over":    edit(func(p []byte) { header.IPv6(p).SetPayloadLength(uint16(len(p))) }),
		"length under":   edit(func(p []byte) { header.IPv6(p).SetPayloadLength(19) }),
		"data offset 60": edit(func(p []byte) { header.TCP(p[header.IPv6MinimumSize:]).SetDataOffset(60) }),
		"data offset 16": edit(func(p []byte) { header.TCP(p[header.IPv6MinimumSize:]).SetDataOffset(16) }),
	}
	for name, packet := range unchanged {
		want := bytes.Clone(packet)
		require.False(t, lowerIPv6MSS(packet, narrowMSS), name)
		require.Equal(t, want, packet, name)
	}
	for length := range syn {
		require.False(t, lowerIPv6MSS(bytes.Clone(syn[:length]), narrowMSS))
	}
}
