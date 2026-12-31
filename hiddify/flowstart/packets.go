// Package flowstart builds the packets that make a UDP flow start as a protocol a filter lets through: a STUN
// check of a video call, a SIP question, an audio stream or a QUIC connection. The server of the flow does not
// know them and drops them, or answers without harm.
package flowstart

import (
	"crypto/rand"
	"encoding/binary"
	"hash/crc32"
)

const (
	stunBindingRequest     = 0x0001
	stunMagicCookie        = 0x2112a442
	stunFingerprintXOR     = 0x5354554e
	stunPeerReflexivePrio  = 0x6e7f1eff
	stunAttrUsername       = 0x0006
	stunAttrNetworkCost    = 0xc057
	stunAttrIceControlling = 0x802a
	stunAttrPriority       = 0x0024
	stunAttrIntegrity      = 0x0008
	stunAttrFingerprint    = 0x8028
)

// iceChars are the characters of an ICE username fragment.
const iceChars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

// STUNConnectivityChecks are two STUN binding requests shaped as the ICE connectivity checks a
// browser sends, as Aether's: USERNAME (xxxx:yyyy), Chrome's network cost, ICE-CONTROLLING,
// PRIORITY, MESSAGE-INTEGRITY (random: there is no shared password) and a valid FINGERPRINT. The
// two share the username and tie breaker, not the transaction id.
func STUNConnectivityChecks() [2][]byte {
	var random [9]byte
	_, _ = rand.Read(random[:])
	username := make([]byte, 9)
	for i := range username {
		if i == 4 {
			username[i] = ':'
			continue
		}
		username[i] = iceChars[int(random[i])%len(iceChars)]
	}
	tieBreaker := make([]byte, 8)
	_, _ = rand.Read(tieBreaker)
	return [2][]byte{stunConnectivityCheck(username, tieBreaker), stunConnectivityCheck(username, tieBreaker)}
}

func stunConnectivityCheck(username []byte, tieBreaker []byte) []byte {
	message := make([]byte, 20, 108)
	binary.BigEndian.PutUint16(message[0:], stunBindingRequest)
	binary.BigEndian.PutUint32(message[4:], stunMagicCookie)
	_, _ = rand.Read(message[8:20])
	integrity := make([]byte, 20)
	_, _ = rand.Read(integrity)
	priority := binary.BigEndian.AppendUint32(nil, stunPeerReflexivePrio)
	message = stunAttribute(message, stunAttrUsername, username)
	message = stunAttribute(message, stunAttrNetworkCost, []byte{0, 1, 0, 10})
	message = stunAttribute(message, stunAttrIceControlling, tieBreaker)
	message = stunAttribute(message, stunAttrPriority, priority)
	message = stunAttribute(message, stunAttrIntegrity, integrity)
	// the length counts the FINGERPRINT that follows, which covers everything before it
	binary.BigEndian.PutUint16(message[2:], uint16(len(message)-20+8))
	fingerprint := crc32.ChecksumIEEE(message) ^ stunFingerprintXOR
	return stunAttribute(message, stunAttrFingerprint, binary.BigEndian.AppendUint32(nil, fingerprint))
}

func stunAttribute(message []byte, kind uint16, value []byte) []byte {
	message = binary.BigEndian.AppendUint16(message, kind)
	message = binary.BigEndian.AppendUint16(message, uint16(len(value)))
	message = append(message, value...)
	for len(message)%4 != 0 {
		message = append(message, 0)
	}
	return message
}

const (
	quicV2Version    = 0x6b3343cf
	quicV2PacketSize = 1200 // a client's Initial is at least 1200 bytes
)

// QUICv2Packet is a QUIC version 2 Initial-shaped packet of 1200 bytes with random connection
// ids, as Aether's version bait: a server that speaks only version 1 answers with a version
// negotiation, so the flow carries an answer before the real handshake.
func QUICv2Packet() []byte {
	packet := make([]byte, 0, quicV2PacketSize)
	packet = append(packet, 0xc3)
	packet = binary.BigEndian.AppendUint32(packet, quicV2Version)
	ids := make([]byte, 16)
	_, _ = rand.Read(ids)
	packet = append(packet, 8)
	packet = append(packet, ids[:8]...)
	packet = append(packet, 8)
	packet = append(packet, ids[8:]...)
	packet = append(packet, 0) // no token
	remaining := quicV2PacketSize - len(packet) - 2
	packet = binary.BigEndian.AppendUint16(packet, 0x4000|uint16(remaining)) // a 2-byte varint
	number := make([]byte, 4)
	_, _ = rand.Read(number)
	packet = append(packet, number...)
	return packet[:quicV2PacketSize]
}
