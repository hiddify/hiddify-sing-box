package secret

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

// An envelope is a sealed text that needs the private key of its recipient (the app, or one device),
// and also an opening password when
// it was sealed with one, and that gives its content back once opened: what it holds (a config, a
// subscription link, another sealed text) is then used as if it had been pasted.
//
//	header = version<<4|flagEnvelope|compression|flagPassword (1) | ephemeral public key (32) [| salt (16)]
//	content key = HKDF-SHA256(X25519(ephemeral, app) [| argon2id(password, salt)])
//	text = base64url(header | ciphertext | tag)
//
// The text has no FullPrefix: a prefix would only say what it is. The header byte and the tag tell
// it apart from other text; a FullPrefix in front is still read.
//
// flagPassword marks an opening password (and the salt); without it the app key alone opens it.
//
// The content key is new for every envelope, so the nonce is zero. The plaintext is
// kind (1) | body: kind 1 means body is the bytes of a sealed text (FullPrefix and base64url
// are added back on opening), so a sealed config inside an envelope costs no base64 twice.
const (
	flagEnvelope      = 1 << 3
	envelopeKeyInfo   = "hiddify-secret-2 envelope"
	envelopeHeaderLen = HeaderLen + argonSaltLen
	envelopeKindText  = 0
	envelopeKindSeal  = 1
)

// ErrOtherRecipient means an envelope without an opening password was sealed for a public key whose
// private key is not here.
var ErrOtherRecipient = errors.New("this text is encrypted for another device or key, and cannot be opened here")

// ErrNeedOpeningPassword means an envelope needs its opening password, or the one given is wrong.
var ErrNeedOpeningPassword = errors.New("this text needs its opening password, or the password is wrong")

// SealEnvelope encrypts plaintext for publicKey (empty = the app's own) and password together:
// both are needed to open it. An empty password seals it for the public key alone. The plaintext is
// compressed first when that makes it smaller.
func SealEnvelope(publicKey, password string, plaintext []byte) (string, error) {
	if publicKey == "" {
		publicKey = PublicKey
	}
	pubRaw, err := DecodeB64(publicKey)
	if err != nil {
		return "", E.Cause(err, "bad public key")
	}
	pub, err := ecdh.X25519().NewPublicKey(pubRaw)
	if err != nil {
		return "", E.Cause(err, "bad public key")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", err
	}
	var salt, passKey []byte
	if password != "" {
		salt = make([]byte, argonSaltLen)
		if _, err := rand.Read(salt); err != nil {
			return "", err
		}
		passKey = passwordKey(password, salt)
	}
	k, err := envelopeKey(eph, pub, eph.PublicKey().Bytes(), pubRaw, passKey)
	if err != nil {
		return "", err
	}
	payload := append([]byte{envelopeKindText}, plaintext...)
	if raw, ok := sealedBytes(strings.TrimSpace(string(plaintext))); ok {
		payload = append([]byte{envelopeKindSeal}, raw...)
	}
	body, comp := compress(payload)
	h := []byte{headerVersion<<4 | flagEnvelope | comp}
	if password != "" {
		h[0] |= flagPassword
	}
	h = append(h, eph.PublicKey().Bytes()...)
	h = append(h, salt...)
	return Encode(append(h, seal(k, body, h)...)), nil
}

// minEnvelopeChars is the base64url length of the smallest envelope: header, kind byte and tag.
const minEnvelopeChars = (HeaderLen + 1 + 16) * 4 / 3

// IsEnvelope reports whether value looks like an envelope (with or without FullPrefix). It needs no
// key; only opening proves it.
func IsEnvelope(value string) bool {
	v, _ := CutPrefix(value)
	if len(v) < minEnvelopeChars || strings.IndexFunc(v, notBase64URL) >= 0 {
		return false
	}
	raw, err := DecodeB64(v[:4]) // the first 3 bytes
	return err == nil && raw[0]>>4 == headerVersion && raw[0]&flagEnvelope != 0
}

func notBase64URL(r rune) bool {
	return !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_')
}

// EnvelopeNeedsPassword reports whether an envelope was sealed with an opening password.
func EnvelopeNeedsPassword(value string) bool {
	raw, err := envelopeBytes(value)
	return err == nil && raw[0]&flagPassword != 0
}

func envelopeBytes(value string) ([]byte, error) {
	rest, _ := CutPrefix(value)
	raw, err := DecodeB64(rest)
	if err != nil || len(raw) < HeaderLen || raw[0]>>4 != headerVersion || raw[0]&flagEnvelope == 0 {
		return nil, ErrCorrupt
	}
	return raw, nil
}

// OpenEnvelope opens an envelope with the app private key, or the first of keys that fits (private
// keys of other recipients, such as one device's own), and password when it has one (the password is
// ignored when it has none). An envelope does not say which key it was sealed for.
func OpenEnvelope(value, password string, keys ...*ecdh.PrivateKey) ([]byte, error) {
	raw, err := envelopeBytes(value)
	if err != nil {
		return nil, err
	}
	headerLen := HeaderLen
	if raw[0]&flagPassword != 0 {
		if password == "" {
			return nil, ErrNeedOpeningPassword
		}
		headerLen = envelopeHeaderLen
	} else {
		password = ""
	}
	if len(raw) < headerLen {
		return nil, ErrCorrupt
	}
	app, err := appPrivateKey()
	hasApp := err == nil && app != nil
	if hasApp {
		keys = append([]*ecdh.PrivateKey{app}, keys...)
	}
	if len(keys) == 0 {
		return nil, ErrNoPrivateKey
	}
	h := raw[:headerLen]
	ephRaw := h[1:HeaderLen]
	eph, err := ecdh.X25519().NewPublicKey(ephRaw)
	if err != nil {
		return nil, ErrCorrupt
	}
	var passKey []byte
	if password != "" {
		passKey = passwordKey(password, h[HeaderLen:])
	}
	var body []byte
	opened := false
	for _, priv := range keys {
		k, err := envelopeKey(priv, eph, ephRaw, priv.PublicKey().Bytes(), passKey)
		if err != nil {
			return nil, err
		}
		if body, err = open(k, raw[headerLen:], h); err == nil {
			opened = true
			break
		}
	}
	if !opened {
		switch {
		case password != "":
			return nil, ErrNeedOpeningPassword
		case !hasApp:
			return nil, ErrNoPrivateKey // it may be sealed for the app key, which this build lacks
		}
		return nil, ErrOtherRecipient
	}
	payload, err := decompress(body, h[0]&compMask)
	if err != nil || len(payload) == 0 {
		return nil, ErrCorrupt
	}
	switch payload[0] {
	case envelopeKindText:
		return payload[1:], nil
	case envelopeKindSeal:
		return []byte(FullPrefix + Encode(payload[1:])), nil
	}
	return nil, ErrCorrupt
}

func envelopeKey(priv *ecdh.PrivateKey, pub *ecdh.PublicKey, ephPub, recipientPub, passKey []byte) ([]byte, error) {
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, ErrCorrupt
	}
	hkdfSalt := append(append([]byte{}, ephPub...), recipientPub...)
	return hkdf.Key(sha256.New, append(shared, passKey...), hkdfSalt, envelopeKeyInfo, contentKeyLen)
}

// sealedBytes returns the bytes of a sealed text, when writing them back gives the same text.
func sealedBytes(s string) ([]byte, bool) {
	rest, ok := CutPrefix(s)
	if !ok {
		return nil, false
	}
	raw, err := DecodeB64(rest)
	if err != nil || len(raw) == 0 || Encode(raw) != rest {
		return nil, false
	}
	return raw, true
}
