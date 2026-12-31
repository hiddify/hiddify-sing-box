// Ported from MetaCubeX/mihomo, transport/webrtc-obfs at a0585091d5e9 (GPL-3.0), by nxvr443, whose
// github.com/nxvr443/webrtc-obfs and Aetheria (MIT) it comes from.

package webrtcobfs

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"errors"
	"math/big"
	"time"
)

const (
	dtlsRecordHdrLen    = 13
	dtlsHandshakeHdrLen = 12

	dtlsContentCCS       = 20
	dtlsContentHandshake = 22

	dtlsVer10 = 0xFEFF
	dtlsVer12 = 0xFEFD

	dtlsHSClientHello        = 1
	dtlsHSServerHello        = 2
	dtlsHSHelloVerifyRequest = 3
	dtlsHSCertificate        = 11
	dtlsHSServerKeyExchange  = 12
	dtlsHSCertificateRequest = 13
	dtlsHSServerHelloDone    = 14
	dtlsHSCertificateVerify  = 15
	dtlsHSClientKeyExchange  = 16
	dtlsHSFinished           = 20

	tlsCipherECDHEECDSAAES128GCMSHA256 = 0xC02B
	tlsExtRenegotiationInfo            = 0xFF01
	tlsExtSupportedGroups              = 0x000A
	tlsExtECPointFormats               = 0x000B
	tlsExtSignatureAlgorithms          = 0x000D
	tlsExtUseSRTP                      = 0x000E
	tlsExtExtendedMasterSecret         = 0x0017

	tlsCurveX25519             = 0x001D
	tlsSigECDSASecp256r1SHA256 = 0x0403
	srtpProfileAEADAES128GCM   = 0x0007
)

var (
	errDTLSBadRecord   = errors.New("webrtcobfs: invalid dtls record")
	errDTLSHandshake   = errors.New("webrtcobfs: dtls handshake failed")
	errDTLSMissingSRTP = errors.New("webrtcobfs: peer missing use_srtp aes-128-gcm")
	errDTLSBadFinished = errors.New("webrtcobfs: dtls finished verify mismatch")
)

var greaseList = [16]uint16{
	0x0A0A, 0x1A1A, 0x2A2A, 0x3A3A,
	0x4A4A, 0x5A5A, 0x6A6A, 0x7A7A,
	0x8A8A, 0x9A9A, 0xAAAA, 0xBABA,
	0xCACA, 0xDADA, 0xEAEA, 0xFAFA,
}

func isDTLSRecord(b []byte) bool {
	return len(b) >= dtlsRecordHdrLen && b[0] >= 20 && b[0] <= 63
}

func randGREASE() uint16 {
	var b [1]byte
	_, _ = rand.Read(b[:])
	return greaseList[b[0]&0x0F]
}

// tlsPRFSHA256 implements RFC 5246 Section 5 P_SHA256 PRF.
func tlsPRFSHA256(secret []byte, label string, seed []byte, outLen int) []byte {
	labelSeed := make([]byte, len(label)+len(seed))
	copy(labelSeed, label)
	copy(labelSeed[len(label):], seed)

	out := make([]byte, 0, outLen)
	a := labelSeed
	for len(out) < outLen {
		mac := hmac.New(sha256.New, secret)
		mac.Write(a)
		a = mac.Sum(nil)

		mac = hmac.New(sha256.New, secret)
		mac.Write(a)
		mac.Write(labelSeed)
		out = append(out, mac.Sum(nil)...)
	}
	return out[:outLen]
}

func generateEphemeralCert() ([]byte, *ecdsa.PrivateKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "WebRTC"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(30 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, err
	}
	return der, priv, nil
}

// dtlsRecord marshaling helpers
func marshalDTLSRecord(contentType uint8, ver, epoch uint16, seq uint64, payload []byte) []byte {
	out := make([]byte, dtlsRecordHdrLen+len(payload))
	out[0] = contentType
	binary.BigEndian.PutUint16(out[1:3], ver)
	binary.BigEndian.PutUint16(out[3:5], epoch)
	// 48-bit sequence number
	out[5] = byte(seq >> 40)
	out[6] = byte(seq >> 32)
	out[7] = byte(seq >> 24)
	out[8] = byte(seq >> 16)
	out[9] = byte(seq >> 8)
	out[10] = byte(seq)
	binary.BigEndian.PutUint16(out[11:13], uint16(len(payload)))
	copy(out[dtlsRecordHdrLen:], payload)
	return out
}

func marshalDTLSHandshake(hsType uint8, msgSeq uint16, body []byte) []byte {
	l := len(body)
	out := make([]byte, dtlsHandshakeHdrLen+l)
	out[0] = hsType
	out[1] = byte(l >> 16)
	out[2] = byte(l >> 8)
	out[3] = byte(l)
	binary.BigEndian.PutUint16(out[4:6], msgSeq)
	// frag_offset = 0 (3 bytes)
	out[9] = byte(l >> 16)
	out[10] = byte(l >> 8)
	out[11] = byte(l)
	copy(out[dtlsHandshakeHdrLen:], body)
	return out
}

type dtlsRec struct {
	contentType uint8
	ver         uint16
	epoch       uint16
	seq         uint64
	payload     []byte
}

func parseDTLSRecords(datagram []byte) ([]dtlsRec, error) {
	var recs []dtlsRec
	off := 0
	for off < len(datagram) {
		if off+dtlsRecordHdrLen > len(datagram) {
			return nil, errDTLSBadRecord
		}
		ct := datagram[off]
		ver := binary.BigEndian.Uint16(datagram[off+1 : off+3])
		epoch := binary.BigEndian.Uint16(datagram[off+3 : off+5])
		seq := uint64(datagram[off+5])<<40 |
			uint64(datagram[off+6])<<32 |
			uint64(datagram[off+7])<<24 |
			uint64(datagram[off+8])<<16 |
			uint64(datagram[off+9])<<8 |
			uint64(datagram[off+10])
		l := int(binary.BigEndian.Uint16(datagram[off+11 : off+13]))
		if off+dtlsRecordHdrLen+l > len(datagram) {
			return nil, errDTLSBadRecord
		}
		recs = append(recs, dtlsRec{
			contentType: ct,
			ver:         ver,
			epoch:       epoch,
			seq:         seq,
			payload:     datagram[off+dtlsRecordHdrLen : off+dtlsRecordHdrLen+l],
		})
		off += dtlsRecordHdrLen + l
	}
	return recs, nil
}

type dtlsHS struct {
	hsType uint8
	msgSeq uint16
	body   []byte
	raw    []byte
}

func parseDTLSHandshake(p []byte) (dtlsHS, error) {
	var h dtlsHS
	if len(p) < dtlsHandshakeHdrLen {
		return h, errDTLSBadRecord
	}
	l := int(p[1])<<16 | int(p[2])<<8 | int(p[3])
	if len(p) < dtlsHandshakeHdrLen+l {
		return h, errDTLSBadRecord
	}
	h.hsType = p[0]
	h.msgSeq = binary.BigEndian.Uint16(p[4:6])
	h.body = p[dtlsHandshakeHdrLen : dtlsHandshakeHdrLen+l]
	h.raw = p[:dtlsHandshakeHdrLen+l]
	return h, nil
}

func appendExt(b []byte, extType uint16, val []byte) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint16(hdr[0:2], extType)
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(val)))
	b = append(b, hdr[:]...)
	return append(b, val...)
}

func buildClientHelloBody(random [32]byte, grease [3]uint16, cookie []byte) []byte {
	b := make([]byte, 0, 192)
	b = append(b, 0xFE, 0xFD) // DTLS 1.2
	b = append(b, random[:]...)
	b = append(b, 0) // session_id len = 0
	b = append(b, byte(len(cookie)))
	b = append(b, cookie...)

	// Cipher suites: GREASE + browser-like ECDSA/RSA AES-GCM suites
	g1 := grease[0]
	suites := []uint16{g1, tlsCipherECDHEECDSAAES128GCMSHA256, 0xC02F, 0xCCA9, 0xCCA8, 0xC02C, 0xC030}
	var sl [2]byte
	binary.BigEndian.PutUint16(sl[:], uint16(len(suites)*2))
	b = append(b, sl[:]...)
	for _, s := range suites {
		var sb [2]byte
		binary.BigEndian.PutUint16(sb[:], s)
		b = append(b, sb[:]...)
	}
	// Compression methods: null
	b = append(b, 1, 0)

	// Extensions
	ext := make([]byte, 0, 96)
	g2 := grease[1]
	ext = appendExt(ext, g2, nil)
	ext = appendExt(ext, tlsExtRenegotiationInfo, []byte{0})
	ext = appendExt(ext, tlsExtSupportedGroups, []byte{0, 4, 0x00, 0x1D, 0x00, 0x17})
	ext = appendExt(ext, tlsExtECPointFormats, []byte{1, 0})
	ext = appendExt(ext, tlsExtSignatureAlgorithms, []byte{0, 4, 0x04, 0x03, 0x08, 0x04})
	// use_srtp: SRTP_AEAD_AES_128_GCM (0x0007), mki_len=0
	ext = appendExt(ext, tlsExtUseSRTP, []byte{0, 2, 0x00, 0x07, 0})
	ext = appendExt(ext, tlsExtExtendedMasterSecret, nil)
	g3 := grease[2]
	ext = appendExt(ext, g3, []byte{0})

	var el [2]byte
	binary.BigEndian.PutUint16(el[:], uint16(len(ext)))
	b = append(b, el[:]...)
	b = append(b, ext...)
	return b
}

func parseClientHello(body []byte) (random [32]byte, cookie []byte, hasSRTP, hasEMS bool, err error) {
	if len(body) < 35 {
		return random, nil, false, false, errDTLSBadRecord
	}
	copy(random[:], body[2:34])
	off := 34
	sidLen := int(body[off])
	off += 1 + sidLen
	if off >= len(body) {
		return random, nil, false, false, errDTLSBadRecord
	}
	cLen := int(body[off])
	off++
	if off+cLen > len(body) {
		return random, nil, false, false, errDTLSBadRecord
	}
	cookie = body[off : off+cLen]
	off += cLen
	if off+2 > len(body) {
		return random, nil, false, false, errDTLSBadRecord
	}
	csLen := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2 + csLen
	if off >= len(body) {
		return random, nil, false, false, errDTLSBadRecord
	}
	compLen := int(body[off])
	off += 1 + compLen
	if off+2 > len(body) {
		return random, cookie, false, false, nil
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	extEnd := off + extTotal
	if extEnd > len(body) {
		return random, nil, false, false, errDTLSBadRecord
	}
	for off+4 <= extEnd {
		et := binary.BigEndian.Uint16(body[off : off+2])
		el := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		ev := body[off+4:]
		if off+4+el > extEnd {
			return random, nil, false, false, errDTLSBadRecord
		}
		ev = ev[:el]
		switch et {
		case tlsExtExtendedMasterSecret:
			hasEMS = true
		case tlsExtUseSRTP:
			if len(ev) >= 4 {
				pLen := int(binary.BigEndian.Uint16(ev[0:2]))
				for i := 2; i+1 < 2+pLen && i+1 < len(ev); i += 2 {
					if binary.BigEndian.Uint16(ev[i:i+2]) == srtpProfileAEADAES128GCM {
						hasSRTP = true
					}
				}
			}
		}
		off += 4 + el
	}
	return random, cookie, hasSRTP, hasEMS, nil
}

func buildServerHelloBody(random [32]byte, useEMS bool) []byte {
	b := make([]byte, 0, 96)
	b = append(b, 0xFE, 0xFD)
	b = append(b, random[:]...)
	b = append(b, 0)          // session_id len
	b = append(b, 0xC0, 0x2B) // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
	b = append(b, 0)          // compression null

	ext := make([]byte, 0, 32)
	ext = appendExt(ext, tlsExtRenegotiationInfo, []byte{0})
	ext = appendExt(ext, tlsExtECPointFormats, []byte{1, 0})
	ext = appendExt(ext, tlsExtUseSRTP, []byte{0, 2, 0x00, 0x07, 0})
	if useEMS {
		ext = appendExt(ext, tlsExtExtendedMasterSecret, nil)
	}
	var el [2]byte
	binary.BigEndian.PutUint16(el[:], uint16(len(ext)))
	b = append(b, el[:]...)
	b = append(b, ext...)
	return b
}

func parseServerHello(body []byte) (random [32]byte, hasSRTP, hasEMS bool, err error) {
	if len(body) < 38 {
		return random, false, false, errDTLSBadRecord
	}
	copy(random[:], body[2:34])
	off := 34
	sidLen := int(body[off])
	off += 1 + sidLen + 3 // cipher(2) + comp(1)
	if off+2 > len(body) {
		return random, false, false, errDTLSBadRecord
	}
	extTotal := int(binary.BigEndian.Uint16(body[off : off+2]))
	off += 2
	extEnd := off + extTotal
	if extEnd > len(body) {
		return random, false, false, errDTLSBadRecord
	}
	for off+4 <= extEnd {
		et := binary.BigEndian.Uint16(body[off : off+2])
		el := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		if off+4+el > extEnd {
			return random, false, false, errDTLSBadRecord
		}
		ev := body[off+4 : off+4+el]
		switch et {
		case tlsExtExtendedMasterSecret:
			hasEMS = true
		case tlsExtUseSRTP:
			if len(ev) >= 4 {
				pLen := int(binary.BigEndian.Uint16(ev[0:2]))
				for i := 2; i+1 < 2+pLen && i+1 < len(ev); i += 2 {
					if binary.BigEndian.Uint16(ev[i:i+2]) == srtpProfileAEADAES128GCM {
						hasSRTP = true
					}
				}
			}
		}
		off += 4 + el
	}
	return random, hasSRTP, hasEMS, nil
}

// dtlsAEADState handles DTLS 1.2 AES-128-GCM record encryption/decryption (RFC 5288).
type dtlsAEADState struct {
	clientAEAD cipher.AEAD
	serverAEAD cipher.AEAD
	clientIV   [4]byte
	serverIV   [4]byte
}

func newDTLSAEAD(masterSecret []byte, clientRandom, serverRandom [32]byte) (*dtlsAEADState, error) {
	seed := make([]byte, 64)
	copy(seed[0:32], serverRandom[:])
	copy(seed[32:64], clientRandom[:])
	// TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: 2*16B keys + 2*4B implicit IVs = 40 bytes
	kb := tlsPRFSHA256(masterSecret, "key expansion", seed, 40)
	cb, err := aes.NewCipher(kb[0:16])
	if err != nil {
		return nil, err
	}
	ca, err := cipher.NewGCM(cb)
	if err != nil {
		return nil, err
	}
	sb, err := aes.NewCipher(kb[16:32])
	if err != nil {
		return nil, err
	}
	sa, err := cipher.NewGCM(sb)
	if err != nil {
		return nil, err
	}
	st := &dtlsAEADState{clientAEAD: ca, serverAEAD: sa}
	copy(st.clientIV[:], kb[32:36])
	copy(st.serverIV[:], kb[36:40])
	return st, nil
}

func dtlsGCMNonce(iv [4]byte, explicit []byte) [12]byte {
	var n [12]byte
	copy(n[0:4], iv[:])
	copy(n[4:12], explicit)
	return n
}

func dtlsGCMAAD(epoch uint16, seq uint64, contentType uint8, ver uint16, plainLen int) [13]byte {
	var aad [13]byte
	binary.BigEndian.PutUint16(aad[0:2], epoch)
	aad[2] = byte(seq >> 40)
	aad[3] = byte(seq >> 32)
	aad[4] = byte(seq >> 24)
	aad[5] = byte(seq >> 16)
	aad[6] = byte(seq >> 8)
	aad[7] = byte(seq)
	aad[8] = contentType
	binary.BigEndian.PutUint16(aad[9:11], ver)
	binary.BigEndian.PutUint16(aad[11:13], uint16(plainLen))
	return aad
}

func (a *dtlsAEADState) sealFinished(isClient bool, epoch uint16, seq uint64, hsRaw []byte) []byte {
	var explicit [8]byte
	binary.BigEndian.PutUint16(explicit[0:2], epoch)
	explicit[2] = byte(seq >> 40)
	explicit[3] = byte(seq >> 32)
	explicit[4] = byte(seq >> 24)
	explicit[5] = byte(seq >> 16)
	explicit[6] = byte(seq >> 8)
	explicit[7] = byte(seq)

	var iv [4]byte
	var gcm cipher.AEAD
	if isClient {
		iv, gcm = a.clientIV, a.clientAEAD
	} else {
		iv, gcm = a.serverIV, a.serverAEAD
	}
	nonce := dtlsGCMNonce(iv, explicit[:])
	aad := dtlsGCMAAD(epoch, seq, dtlsContentHandshake, dtlsVer12, len(hsRaw))
	ct := gcm.Seal(nil, nonce[:], hsRaw, aad[:])
	payload := make([]byte, 8+len(ct))
	copy(payload[0:8], explicit[:])
	copy(payload[8:], ct)
	return marshalDTLSRecord(dtlsContentHandshake, dtlsVer12, epoch, seq, payload)
}

func (a *dtlsAEADState) openFinished(fromClient bool, rec dtlsRec) ([]byte, error) {
	if len(rec.payload) < 8+16 {
		return nil, errDTLSBadRecord
	}
	explicit := rec.payload[0:8]
	ct := rec.payload[8:]
	plainLen := len(ct) - 16
	var iv [4]byte
	var gcm cipher.AEAD
	if fromClient {
		iv, gcm = a.clientIV, a.clientAEAD
	} else {
		iv, gcm = a.serverIV, a.serverAEAD
	}
	nonce := dtlsGCMNonce(iv, explicit)
	aad := dtlsGCMAAD(rec.epoch, rec.seq, rec.contentType, rec.ver, plainLen)
	return gcm.Open(nil, nonce[:], ct, aad[:])
}

func deriveMasterSecret(preMaster []byte, clientRandom, serverRandom [32]byte, transcript []byte, useEMS bool) []byte {
	if useEMS {
		sum := sha256.Sum256(transcript)
		return tlsPRFSHA256(preMaster, "extended master secret", sum[:], 48)
	}
	seed := make([]byte, 64)
	copy(seed[0:32], clientRandom[:])
	copy(seed[32:64], serverRandom[:])
	return tlsPRFSHA256(preMaster, "master secret", seed, 48)
}

func exportSRTPKeys(masterSecret []byte, clientRandom, serverRandom [32]byte, isClient bool) (*srtpKeyPair, error) {
	seed := make([]byte, 64)
	copy(seed[0:32], clientRandom[:])
	copy(seed[32:64], serverRandom[:])
	kb := tlsPRFSHA256(masterSecret, "EXTRACTOR-dtls_srtp", seed, 56)
	return deriveSRTPKeyPair(kb, isClient)
}

func finishedVerifyData(masterSecret []byte, label string, transcript []byte) []byte {
	sum := sha256.Sum256(transcript)
	return tlsPRFSHA256(masterSecret, label, sum[:], 12)
}

func certificateBody(der []byte) []byte {
	body := make([]byte, 6+len(der))
	for i, length := range []int{len(der) + 3, len(der)} {
		body[3*i], body[3*i+1], body[3*i+2] = byte(length>>16), byte(length>>8), byte(length)
	}
	copy(body[6:], der)
	return body
}

func signatureBody(key *ecdsa.PrivateKey, content []byte) ([]byte, error) {
	digest := sha256.Sum256(content)
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		return nil, err
	}
	body := binary.BigEndian.AppendUint16(nil, tlsSigECDSASecp256r1SHA256)
	body = binary.BigEndian.AppendUint16(body, uint16(len(signature)))
	return append(body, signature...), nil
}
