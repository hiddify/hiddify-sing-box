package flowstart

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	mrand "math/rand/v2"
)

// The packets in this file are ported from https://github.com/GFW-knocker/Xray-core (common/protocol/rtp,
// common/protocol/sip and transport/internet/finalmask/noise/presets.go at ca5aa6c5e93f, Mozilla Public
// License 2.0).

const (
	QUICv1 = 0x00000001
	QUICv2 = quicV2Version
)

// quicFirstBytes are long-header first bytes, so that none is always the same.
var quicFirstBytes = []byte{0xdc, 0xde, 0xd3, 0xd9, 0xd0, 0xec, 0xee, 0xe3}

// QUICHeader is a QUIC long header of the version, 18 bytes with a random connection id and no packet after it,
// though its length tells of one.
func QUICHeader(version uint32) []byte {
	packet := make([]byte, 0, 18)
	packet = append(packet, quicFirstBytes[mrand.IntN(len(quicFirstBytes))])
	packet = binary.BigEndian.AppendUint32(packet, version)
	packet = append(packet, 8)
	packet = append(packet, randomBytes(8)...)
	return append(packet, 0, 0, 0x44, 0xd0) // no source id, no token, the length
}

// SIPOptions is a SIP OPTIONS request (RFC 3261, 11), with which a phone keeps in touch with its server. The names,
// addresses and ids are new each time.
func SIPOptions() []byte {
	id := hex.EncodeToString(randomBytes(24))
	host := fmt.Sprintf("10.%d.%d.%d", mrand.IntN(256), mrand.IntN(256), 1+mrand.IntN(254))
	from, to := 100+mrand.IntN(9900), 100+mrand.IntN(9900)
	return fmt.Appendf(nil, "OPTIONS sip:%d@%s SIP/2.0\r\n"+
		"Via: SIP/2.0/UDP %s:5060;branch=z9hG4bK%s;rport\r\n"+
		"Max-Forwards: 70\r\n"+
		"From: <sip:%d@%s>;tag=%s\r\n"+
		"To: <sip:%d@%s>\r\n"+
		"Call-ID: %s@%s\r\n"+
		"CSeq: %d OPTIONS\r\n"+
		"Accept: application/sdp\r\n"+
		"Content-Length: 0\r\n\r\n",
		to, host, host, id[:16], from, host, id[16:26], to, host, id[26:], host, 1+mrand.IntN(999))
}

// minStream is the least number of packets of a stream: a source counts only after some packets with consecutive
// sequence numbers (RFC 3550, A.1).
const minStream = 3

// RTPStream is the start of an audio stream, count packets but at least minStream: RTP with G.711, or, if secure,
// SRTP with Opus as a browser sends it. There are random bytes where the audio would be.
func RTPStream(secure bool, count int) [][]byte {
	start := randomBytes(11)
	sequence := binary.BigEndian.Uint16(start) >> 1 // away from the wrap (RFC 3711, 3.3.1)
	timestamp := binary.BigEndian.Uint32(start[2:])
	packets := make([][]byte, 0, max(count, minStream))
	for range max(count, minStream) {
		first, kind, step, size := byte(0x80), byte(0), uint32(160), 160 // 20 ms of 8000 Hz
		if secure {
			first, kind, step = 0x90, 111, 960 // 20 ms of 48000 Hz
			size = 60 + mrand.IntN(60) + 10    // with the tag of AES_CM_128_HMAC_SHA1_80
		}
		packet := make([]byte, 0, 20+size)
		packet = append(packet, first, kind)
		packet = binary.BigEndian.AppendUint16(packet, sequence)
		packet = binary.BigEndian.AppendUint32(packet, timestamp)
		packet = append(packet, start[6:10]...) // the source
		if secure {
			packet = append(packet, 0xbe, 0xde, 0, 1, 1<<4, start[10], 0, 0) // the audio level (RFC 8285, RFC 6464)
		}
		packets = append(packets, append(packet, randomBytes(size)...))
		sequence++
		timestamp += step
	}
	return packets
}

func randomBytes(size int) []byte {
	b := make([]byte, size)
	_, _ = rand.Read(b) // never fails
	return b
}
