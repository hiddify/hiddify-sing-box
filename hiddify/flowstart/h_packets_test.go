package flowstart

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"testing"

	"github.com/stretchr/testify/require"
)

func hSTUNAttributes(t *testing.T, packet []byte) ([]uint16, map[uint16][]byte) {
	var kinds []uint16
	values := map[uint16][]byte{}
	for at := 20; at < len(packet); {
		kind, length := binary.BigEndian.Uint16(packet[at:]), int(binary.BigEndian.Uint16(packet[at+2:]))
		kinds = append(kinds, kind)
		values[kind] = packet[at+4 : at+4+length]
		at += 4 + (length+3)/4*4
		require.LessOrEqual(t, at, len(packet))
	}
	return kinds, values
}

func TestH_STUNIsICECheck(t *testing.T) {
	checks := STUNConnectivityChecks()
	var usernames, tieBreakers, transactions [2]string
	for i, check := range checks {
		require.Equal(t, uint16(0x0001), binary.BigEndian.Uint16(check))
		require.Equal(t, uint32(0x2112a442), binary.BigEndian.Uint32(check[4:]))
		require.Equal(t, len(check)-20, int(binary.BigEndian.Uint16(check[2:])))
		kinds, values := hSTUNAttributes(t, check)
		require.Equal(t, []uint16{0x0006, 0xc057, 0x802a, 0x0024, 0x0008, 0x8028}, kinds)
		require.Len(t, values[0x0006], 9)
		require.Equal(t, byte(':'), values[0x0006][4])
		require.Equal(t, uint32(0x6e7f1eff), binary.BigEndian.Uint32(values[0x0024]))
		require.Len(t, values[0x0008], 20)
		fingerprint := crc32.ChecksumIEEE(check[:len(check)-8]) ^ 0x5354554e
		require.Equal(t, fingerprint, binary.BigEndian.Uint32(values[0x8028]))
		usernames[i], tieBreakers[i], transactions[i] = string(values[0x0006]), string(values[0x802a]), string(check[8:20])
	}
	require.Equal(t, usernames[0], usernames[1])
	require.Equal(t, tieBreakers[0], tieBreakers[1])
	require.NotEqual(t, transactions[0], transactions[1])
}

func TestH_QUICv2Packet(t *testing.T) {
	packet := QUICv2Packet()
	require.Len(t, packet, 1200)
	require.Equal(t, byte(0xc3), packet[0])
	require.Equal(t, uint32(0x6b3343cf), binary.BigEndian.Uint32(packet[1:]))
	require.Equal(t, byte(8), packet[5])
	require.Equal(t, byte(8), packet[14])
	require.Equal(t, byte(0), packet[23], "no token")
	require.Equal(t, 1200-26, int(binary.BigEndian.Uint16(packet[24:])&0x3fff))
}

// The packets of a stream count up, with one source: a filter takes a few of them for RTP.
func TestH_RTPStream(t *testing.T) {
	for _, secure := range []bool{false, true} {
		require.Len(t, RTPStream(secure, 1), minStream)
		packets := RTPStream(secure, 8)
		require.Len(t, packets, 8)
		first := packets[0]
		step := uint32(160)
		if secure {
			step = 960
		}
		for i, packet := range packets {
			require.Equal(t, binary.BigEndian.Uint16(first[2:])+uint16(i), binary.BigEndian.Uint16(packet[2:]))
			require.Equal(t, binary.BigEndian.Uint32(first[4:])+step*uint32(i), binary.BigEndian.Uint32(packet[4:]))
			require.Equal(t, first[8:12], packet[8:12])
			if secure {
				require.Equal(t, []byte{0x90, 111}, packet[:2])
				require.Equal(t, []byte{0xbe, 0xde, 0, 1}, packet[12:16])
				require.GreaterOrEqual(t, len(packet), 20+60+10)
			} else {
				require.Equal(t, []byte{0x80, 0}, packet[:2])
				require.Len(t, packet, 12+160)
			}
		}
		require.NotEqual(t, first[8:12], RTPStream(secure, 3)[0][8:12])
	}
}

func TestH_SIPOptions(t *testing.T) {
	packet := SIPOptions()
	require.True(t, bytes.HasPrefix(packet, []byte("OPTIONS sip:")))
	require.True(t, bytes.HasSuffix(packet, []byte("\r\n\r\n")))
	for _, header := range []string{"Via: SIP/2.0/UDP 10.", "From: <sip:", "To: <sip:", "Call-ID: ", "CSeq: ", "Content-Length: 0"} {
		require.Contains(t, string(packet), "\r\n"+header)
	}
	require.NotEqual(t, packet, SIPOptions())
}

func TestH_QUICHeader(t *testing.T) {
	require.Equal(t, uint32(1), binary.BigEndian.Uint32(QUICHeader(QUICv1)[1:]))
	packet := QUICHeader(QUICv2)
	require.Len(t, packet, 18)
	require.Equal(t, uint32(0x6b3343cf), binary.BigEndian.Uint32(packet[1:]))
	require.Equal(t, []byte{0, 0, 0x44, 0xd0}, packet[14:])
	require.NotEqual(t, packet[6:14], QUICHeader(QUICv2)[6:14])
}
