// The two sides of the handshake follow those of MetaCubeX/mihomo, transport/webrtc-obfs at a0585091d5e9
// (GPL-3.0). Changes: a flight that has to go out again is the same one, in new records. There the server made
// new keys for each ClientHello that came again, so no handshake ended where an answer takes longer than the
// client waits; and a Finished that came again, as after a lost answer, was an error.

package webrtcobfs

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
)

// flight is what one side sends at once: the handshake messages and, with aead, its Finished.
type flight struct {
	version  uint16
	messages [][]byte
	finished []byte
	aead     *dtlsAEADState
}

// records are the numbers of the records of one side, for each epoch.
type records struct {
	isClient bool
	next     [2]uint64
}

func (r *records) number(epoch int) uint64 {
	r.next[epoch]++
	return r.next[epoch] - 1
}

func (r *records) marshal(f *flight) (datagram []byte) {
	for _, message := range f.messages {
		datagram = append(datagram, marshalDTLSRecord(dtlsContentHandshake, f.version, 0, r.number(0), message)...)
	}
	if f.finished != nil {
		datagram = append(datagram, marshalDTLSRecord(dtlsContentCCS, dtlsVer12, 0, r.number(0), []byte{1})...)
		datagram = append(datagram, f.aead.sealFinished(r.isClient, 1, r.number(1), f.finished)...)
	}
	return datagram
}

// clientHandshake is DTLS 1.2 with X25519, ECDSA, AES-128-GCM and use_srtp, as a browser's WebRTC does it. The
// certificates are made for it and trusted as they are: who the server is, the protocol inside checks.
type clientHandshake struct {
	records
	random, serverRandom [32]byte
	grease               [3]uint16
	last                 *flight // to send again when nothing comes
	hello                []byte  // the ClientHello the server answers with its own
	transcript           []byte
	expected             uint16 // the number of the server's next message
	useEMS               bool
	masterSecret         []byte
	aead                 *dtlsAEADState
	serverKey            *ecdsa.PublicKey
	serverShare          []byte
	certRequested        bool
	keys                 *srtpKeyPair // when done
}

func newClientHandshake() *clientHandshake {
	c := &clientHandshake{records: records{isClient: true}, grease: [3]uint16{randGREASE(), randGREASE(), randGREASE()}}
	_, _ = rand.Read(c.random[:])
	c.hello = marshalDTLSHandshake(dtlsHSClientHello, 0, buildClientHelloBody(c.random, c.grease, nil))
	// the first record says DTLS 1.0, as Chrome's
	c.last = &flight{version: dtlsVer10, messages: [][]byte{c.hello}}
	return c
}

func (c *clientHandshake) resend() []byte { return c.marshal(c.last) }

// handle reads a datagram of the server and returns what to answer, nil for nothing. After an error the
// handshake goes on: the packet may be anyone's.
func (c *clientHandshake) handle(datagram []byte) ([]byte, error) {
	recs, err := parseDTLSRecords(datagram)
	if err != nil {
		return nil, err
	}
	for _, rec := range recs {
		if rec.contentType != dtlsContentHandshake {
			continue
		}
		if rec.epoch == 1 {
			if err = c.handleFinished(rec); err != nil {
				return nil, err
			}
			continue
		}
		hs, err := parseDTLSHandshake(rec.payload)
		if err != nil {
			return nil, err
		}
		if rec.epoch != 0 || c.last.finished != nil {
			continue // sent again
		}
		answer, err := c.handleMessage(hs)
		if answer || err != nil {
			if err != nil {
				return nil, err
			}
			return c.resend(), nil
		}
	}
	return nil, nil
}

func (c *clientHandshake) handleFinished(rec dtlsRec) error {
	if c.keys != nil {
		return nil
	}
	if c.last.finished == nil {
		return errDTLSHandshake
	}
	plain, err := c.aead.openFinished(false, rec)
	if err != nil {
		return err
	}
	hs, err := parseDTLSHandshake(plain)
	if err != nil || hs.hsType != dtlsHSFinished || !hmac.Equal(hs.body, finishedVerifyData(c.masterSecret, "server finished", c.transcript)) {
		return errDTLSBadFinished
	}
	c.keys, err = exportSRTPKeys(c.masterSecret, c.random, c.serverRandom, true)
	return err
}

// handleMessage reports whether a new flight is ready.
func (c *clientHandshake) handleMessage(hs dtlsHS) (answer bool, err error) {
	switch hs.hsType {
	case dtlsHSHelloVerifyRequest:
		if len(hs.body) < 3 || len(hs.body) < 3+int(hs.body[2]) {
			return false, errDTLSBadRecord
		}
		if c.last.version == dtlsVer12 {
			return false, nil // answered already
		}
		cookie := hs.body[3 : 3+int(hs.body[2])]
		c.hello = marshalDTLSHandshake(dtlsHSClientHello, 1, buildClientHelloBody(c.random, c.grease, cookie))
		c.last = &flight{version: dtlsVer12, messages: [][]byte{c.hello}}
		return true, nil
	case dtlsHSServerHello:
		random, hasSRTP, hasEMS, err := parseServerHello(hs.body)
		if err != nil {
			return false, err
		}
		if !hasSRTP {
			return false, errDTLSMissingSRTP
		}
		c.serverRandom, c.useEMS = random, hasEMS
		c.serverKey, c.serverShare, c.certRequested = nil, nil, false
		c.transcript = append(append(c.transcript[:0], c.hello...), hs.raw...)
		c.expected = hs.msgSeq + 1
		return false, nil
	}
	if len(c.transcript) == 0 || hs.msgSeq != c.expected {
		return false, nil // not its turn: all come again
	}
	switch hs.hsType {
	case dtlsHSCertificate:
		if len(hs.body) < 6 {
			return false, errDTLSBadRecord
		}
		length := int(hs.body[3])<<16 | int(hs.body[4])<<8 | int(hs.body[5])
		if len(hs.body) < 6+length {
			return false, errDTLSBadRecord
		}
		certificate, err := x509.ParseCertificate(hs.body[6 : 6+length])
		if err != nil {
			return false, err
		}
		key, isECDSA := certificate.PublicKey.(*ecdsa.PublicKey)
		if !isECDSA {
			return false, errDTLSHandshake
		}
		c.serverKey = key
	case dtlsHSServerKeyExchange:
		if err = c.handleKeyExchange(hs.body); err != nil {
			return false, err
		}
	case dtlsHSCertificateRequest:
		c.certRequested = true
	case dtlsHSServerHelloDone:
		if c.serverShare == nil {
			return false, errDTLSHandshake
		}
	default:
		return false, errDTLSHandshake
	}
	c.expected++
	c.transcript = append(c.transcript, hs.raw...)
	if hs.hsType != dtlsHSServerHelloDone {
		return false, nil
	}
	return true, c.finish()
}

func (c *clientHandshake) handleKeyExchange(body []byte) error {
	// named_curve, X25519, the length of the share, the share, the signature
	if c.serverKey == nil || len(body) < 4 || body[0] != 3 || binary.BigEndian.Uint16(body[1:]) != tlsCurveX25519 {
		return errDTLSHandshake
	}
	params := 4 + int(body[3])
	if len(body) < params+4 || len(body) < params+4+int(binary.BigEndian.Uint16(body[params+2:])) {
		return errDTLSBadRecord
	}
	signature := body[params+4 : params+4+int(binary.BigEndian.Uint16(body[params+2:]))]
	digest := sha256.Sum256(bytes.Join([][]byte{c.random[:], c.serverRandom[:], body[:params]}, nil))
	if !ecdsa.VerifyASN1(c.serverKey, digest[:], signature) {
		return errDTLSHandshake
	}
	c.serverShare = bytes.Clone(body[4:params])
	return nil
}

// finish makes the client's last flight.
func (c *clientHandshake) finish() error {
	private, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	serverShare, err := ecdh.X25519().NewPublicKey(c.serverShare)
	if err != nil {
		return err
	}
	shared, err := private.ECDH(serverShare)
	if err != nil {
		return err
	}
	next := &flight{version: dtlsVer12}
	number := binary.BigEndian.Uint16(c.hello[4:]) + 1
	add := func(kind uint8, body []byte) []byte {
		message := marshalDTLSHandshake(kind, number, body)
		number++
		c.transcript = append(c.transcript, message...)
		return message
	}
	var key *ecdsa.PrivateKey
	if c.certRequested {
		var der []byte
		if der, key, err = generateEphemeralCert(); err != nil {
			return err
		}
		next.messages = append(next.messages, add(dtlsHSCertificate, certificateBody(der)))
	}
	share := private.PublicKey().Bytes()
	next.messages = append(next.messages, add(dtlsHSClientKeyExchange, append([]byte{byte(len(share))}, share...)))
	// RFC 7627: the extended master secret goes up to here
	c.masterSecret = deriveMasterSecret(shared, c.random, c.serverRandom, c.transcript, c.useEMS)
	if c.aead, err = newDTLSAEAD(c.masterSecret, c.random, c.serverRandom); err != nil {
		return err
	}
	if key != nil {
		body, err := signatureBody(key, c.transcript)
		if err != nil {
			return err
		}
		next.messages = append(next.messages, add(dtlsHSCertificateVerify, body))
	}
	next.finished, next.aead = add(dtlsHSFinished, finishedVerifyData(c.masterSecret, "client finished", c.transcript)), c.aead
	c.last = next
	return nil
}

// serverHandshake is the other side of clientHandshake.
type serverHandshake struct {
	records
	cookieSecret [32]byte
	random       [32]byte
	clientRandom [32]byte
	hello        *flight // the answer to the ClientHello of clientRandom
	final        *flight // the answer to its Finished
	private      *ecdh.PrivateKey
	transcript   []byte
	useEMS       bool
	masterSecret []byte
	aead         *dtlsAEADState
	keys         *srtpKeyPair // of the last handshake that ended
}

func (s *serverHandshake) cookie(client string, random [32]byte) []byte {
	mac := hmac.New(sha256.New, s.cookieSecret[:])
	mac.Write([]byte(client))
	mac.Write(random[:])
	return mac.Sum(nil)[:20]
}

func (s *serverHandshake) handle(client string, datagram []byte) (answer []byte, err error) {
	recs, err := parseDTLSRecords(datagram)
	if err != nil {
		return nil, err
	}
	for _, rec := range recs {
		if rec.contentType != dtlsContentHandshake {
			continue
		}
		if rec.epoch == 1 {
			return s.handleFinished(rec)
		}
		hs, err := parseDTLSHandshake(rec.payload)
		if err != nil {
			return nil, err
		}
		switch hs.hsType {
		case dtlsHSClientHello:
			return s.handleHello(client, hs)
		case dtlsHSClientKeyExchange:
			if s.aead == nil {
				if err = s.handleKeyExchange(hs); err != nil {
					return nil, err
				}
			}
		}
	}
	return nil, nil
}

func (s *serverHandshake) handleHello(client string, hs dtlsHS) ([]byte, error) {
	random, cookie, hasSRTP, hasEMS, err := parseClientHello(hs.body)
	if err != nil {
		return nil, err
	}
	if !hasSRTP {
		return nil, errDTLSMissingSRTP
	}
	if want := s.cookie(client, random); !hmac.Equal(cookie, want) {
		body := append([]byte{0xFE, 0xFD, byte(len(want))}, want...)
		return s.marshal(&flight{version: dtlsVer12, messages: [][]byte{marshalDTLSHandshake(dtlsHSHelloVerifyRequest, 0, body)}}), nil
	}
	if s.hello != nil && random == s.clientRandom {
		return s.marshal(s.hello), nil
	}
	der, key, err := generateEphemeralCert()
	if err != nil {
		return nil, err
	}
	if s.private, err = ecdh.X25519().GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	s.clientRandom, s.useEMS, s.final, s.aead = random, hasEMS, nil, nil
	_, _ = rand.Read(s.random[:])
	share := s.private.PublicKey().Bytes()
	params := append(binary.BigEndian.AppendUint16([]byte{3}, tlsCurveX25519), byte(len(share)))
	params = append(params, share...)
	signature, err := signatureBody(key, bytes.Join([][]byte{s.clientRandom[:], s.random[:], params}, nil))
	if err != nil {
		return nil, err
	}
	s.hello = &flight{version: dtlsVer12}
	s.transcript = append(s.transcript[:0], hs.raw...)
	for i, message := range []struct {
		kind uint8
		body []byte
	}{
		{dtlsHSServerHello, buildServerHelloBody(s.random, s.useEMS)},
		{dtlsHSCertificate, certificateBody(der)},
		{dtlsHSServerKeyExchange, append(params, signature...)},
		{dtlsHSServerHelloDone, nil},
	} {
		// 0 is the HelloVerifyRequest
		raw := marshalDTLSHandshake(message.kind, uint16(i+1), message.body)
		s.hello.messages = append(s.hello.messages, raw)
		s.transcript = append(s.transcript, raw...)
	}
	return s.marshal(s.hello), nil
}

func (s *serverHandshake) handleKeyExchange(hs dtlsHS) error {
	if s.hello == nil || len(hs.body) < 1 || len(hs.body) < 1+int(hs.body[0]) {
		return errDTLSHandshake
	}
	share, err := ecdh.X25519().NewPublicKey(hs.body[1 : 1+int(hs.body[0])])
	if err != nil {
		return err
	}
	shared, err := s.private.ECDH(share)
	if err != nil {
		return err
	}
	transcript := append(bytes.Clone(s.transcript), hs.raw...)
	secret := deriveMasterSecret(shared, s.clientRandom, s.random, transcript, s.useEMS)
	aead, err := newDTLSAEAD(secret, s.clientRandom, s.random)
	if err != nil {
		return err
	}
	s.transcript, s.masterSecret, s.aead = transcript, secret, aead
	return nil
}

func (s *serverHandshake) handleFinished(rec dtlsRec) ([]byte, error) {
	if s.aead == nil {
		return nil, errDTLSHandshake
	}
	plain, err := s.aead.openFinished(true, rec)
	if err != nil {
		return nil, err
	}
	if s.final != nil { // the client did not get the answer
		return s.marshal(s.final), nil
	}
	hs, err := parseDTLSHandshake(plain)
	if err != nil || hs.hsType != dtlsHSFinished || !hmac.Equal(hs.body, finishedVerifyData(s.masterSecret, "client finished", s.transcript)) {
		return nil, errDTLSBadFinished
	}
	s.transcript = append(s.transcript, hs.raw...)
	keys, err := exportSRTPKeys(s.masterSecret, s.clientRandom, s.random, false)
	if err != nil {
		return nil, err
	}
	s.keys = keys
	number := uint16(len(s.hello.messages) + 1)
	s.final = &flight{finished: marshalDTLSHandshake(dtlsHSFinished, number, finishedVerifyData(s.masterSecret, "server finished", s.transcript)), aead: s.aead}
	return s.marshal(s.final), nil
}
