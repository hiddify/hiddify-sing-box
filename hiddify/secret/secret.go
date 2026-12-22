// Package secret holds Hiddify's app key pair and opens what was encrypted for it.
//
// Anyone can encrypt for the app with its public key (PublicKey, shown in the app and printed by
// `HiddifyCli config pubkey`); only a build that holds the private key opens it. The private key is
// embedded at build time from the hiddify-core CI secret HIDDIFY_PRIVATE_KEY:
//
//	-ldflags "-X github.com/sagernet/sing-box/hiddify/secret.privateKey=<key>"
//
// where <key> is the output of ScramblePrivateKey, or the plain base64url X25519 key.
//
// Users: hiddify-core's confenc (configs encrypted for the app) and the embedded Psiphon config.
//
// A content key encrypts the data (ChaCha20-Poly1305). It is derived from an X25519 exchange
// between a one-time key and the app key (HKDF-SHA256), so the header carries only the one-time
// public key; a decryption password adds the same content key wrapped under argon2id(password):
//
//	header = version<<4|flags (1) | ephemeral public key (32) [| salt (16) | wrapped key (48)]
//
// 33 bytes, 44 characters, without a password; 97 with one.
//
// A sealed text (Seal, Open) is FullPrefix + base64url(header | nonce | ciphertext); its content is
// compressed first (deflate or brotli, whichever is smaller, only when that is smaller), and the
// header is authenticated with it.
//
// An envelope (SealEnvelope, OpenEnvelope, in envelope.go) needs both the private key and an
// opening password.
//
// The private key ships inside the binary, scrambled (scramble.go), so this keeps data out of plain
// sight; it does not stop someone who extracts the key from the binary.
package secret

import (
	"bytes"
	"compress/flate"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strings"

	"github.com/andybalholm/brotli"
	E "github.com/sagernet/sing/common/exceptions"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

// FullPrefix starts a sealed text. LegacyPrefix is what earlier versions wrote; it is still read.
const (
	FullPrefix   = "henc://"
	LegacyPrefix = "hiddify-enc:"
)

// CutPrefix returns value without spaces around it and without FullPrefix or LegacyPrefix, and
// whether it had one.
func CutPrefix(value string) (string, bool) {
	v := strings.TrimSpace(value)
	if rest, ok := strings.CutPrefix(v, FullPrefix); ok {
		return rest, true
	}
	return strings.CutPrefix(v, LegacyPrefix)
}

const (
	headerVersion   = 2
	flagPassword    = 1      // the header has a password slot
	compMask        = 3 << 1 // a sealed text's content compression
	compDeflate     = 1 << 1
	compBrotli      = 2 << 1
	contentKeyLen   = 32
	wrappedKeyLen   = contentKeyLen + chacha20poly1305.Overhead
	argonSaltLen    = 16
	argonTime       = 2
	argonMemoryKiB  = 19 * 1024
	argonThreads    = 1
	contentKeyInfo  = "hiddify-secret-2 content"
	passwordWrapAAD = "hiddify-secret-2 password"

	// MaxSealedSize bounds what Open decompresses.
	MaxSealedSize = 16 << 20

	// HeaderLen is the length of a header without a password slot; HeaderWithPasswordLen with one.
	HeaderLen             = 1 + 32
	HeaderWithPasswordLen = HeaderLen + argonSaltLen + wrappedKeyLen
)

var (
	// ErrNoPrivateKey means this build has no app private key, or the data was encrypted for another key.
	ErrNoPrivateKey = errors.New("this build of Hiddify cannot open encrypted configs; use an official build")
	// ErrWrongPassword means the decryption password is wrong or the data has no password slot.
	ErrWrongPassword = errors.New("the decryption password is wrong, or this config cannot be decrypted")
	// ErrCorrupt means the encrypted data is damaged.
	ErrCorrupt = errors.New("the encrypted config is damaged")
)

// privateKey is set at build time (see the package doc). PublicKey may be overridden the same way;
// otherwise it is derived from the private key, or is the official key.
var (
	privateKey string
	PublicKey  = officialPublicKey
)

// officialPublicKey belongs to the private key in the hiddify-core GitHub Actions secret
// HIDDIFY_PRIVATE_KEY.
const officialPublicKey = "hQ3aUxJdYlsau3PhwivfDoGTV0ZAKgRo6-OBI67Q_hg"

func init() {
	if priv, err := appPrivateKey(); err == nil && priv != nil && PublicKey == officialPublicKey {
		PublicKey = Encode(priv.PublicKey().Bytes())
	}
}

// CanOpen reports whether this build holds the app private key.
func CanOpen() bool {
	priv, err := appPrivateKey()
	return err == nil && priv != nil
}

func appPrivateKey() (*ecdh.PrivateKey, error) {
	if privateKey == "" {
		return nil, nil
	}
	raw, err := DecodeB64(privateKey)
	if err != nil {
		return nil, err
	}
	if raw, err = unscramble(raw); err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

// GenerateKeyPair returns a new app key pair, base64url encoded.
func GenerateKeyPair() (private, public string, err error) {
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return Encode(k.Bytes()), Encode(k.PublicKey().Bytes()), nil
}

// Key is a content key with its header.
type Key struct {
	content []byte
	header  string
}

// Content is the content key, for SealRandom.
func (k *Key) Content() []byte { return k.content }

// Header is the encoded header that lets the app (or the password) recover the key.
func (k *Key) Header() string { return k.header }

// NewKey makes a content key wrapped for publicKey (empty = the app's own), and also for password
// when it is not empty.
func NewKey(publicKey, password string) (*Key, error) {
	if publicKey == "" {
		publicKey = PublicKey
	}
	pubRaw, err := DecodeB64(publicKey)
	if err != nil {
		return nil, E.Cause(err, "bad public key")
	}
	pub, err := ecdh.X25519().NewPublicKey(pubRaw)
	if err != nil {
		return nil, E.Cause(err, "bad public key")
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	k, err := contentKey(eph, pub, eph.PublicKey().Bytes(), pubRaw)
	if err != nil {
		return nil, err
	}
	h := []byte{headerVersion << 4}
	h = append(h, eph.PublicKey().Bytes()...)
	if password != "" {
		h[0] |= flagPassword
		salt := make([]byte, argonSaltLen)
		if _, err := rand.Read(salt); err != nil {
			return nil, err
		}
		h = append(h, salt...)
		h = append(h, seal(passwordKey(password, salt), k, []byte(passwordWrapAAD))...)
	}
	return &Key{content: k, header: Encode(h)}, nil
}

// OpenHeader recovers a content key. With a password it only uses the password slot (that is what
// turning the data back into plain text needs); without one it uses the app private key.
func OpenHeader(header, password string) ([]byte, error) {
	h, err := DecodeB64(header)
	if err != nil {
		return nil, ErrCorrupt
	}
	return openHeaderBytes(h, password)
}

func openHeaderBytes(h []byte, password string) ([]byte, error) {
	if len(h) < HeaderLen || h[0]>>4 != headerVersion {
		return nil, ErrCorrupt
	}
	hasPassword := h[0]&flagPassword != 0
	if hasPassword && len(h) != HeaderWithPasswordLen || !hasPassword && len(h) != HeaderLen {
		return nil, ErrCorrupt
	}
	if password != "" {
		if !hasPassword {
			return nil, ErrWrongPassword
		}
		salt := h[HeaderLen : HeaderLen+argonSaltLen]
		k, err := open(passwordKey(password, salt), h[HeaderLen+argonSaltLen:], []byte(passwordWrapAAD))
		if err != nil {
			return nil, ErrWrongPassword
		}
		return k, nil
	}
	priv, err := appPrivateKey()
	if err != nil || priv == nil {
		return nil, ErrNoPrivateKey
	}
	ephRaw := h[1:HeaderLen]
	eph, err := ecdh.X25519().NewPublicKey(ephRaw)
	if err != nil {
		return nil, ErrCorrupt
	}
	return contentKey(priv, eph, ephRaw, priv.PublicKey().Bytes())
}

// HasPassword reports whether a header has a decryption password slot.
func HasPassword(header string) bool {
	h, err := DecodeB64(header)
	return err == nil && len(h) > 0 && h[0]&flagPassword != 0
}

// Seal encrypts plaintext for publicKey (empty = the app's own), and for password when it is not
// empty, as one FullPrefix text. The plaintext is compressed first when that makes it smaller.
func Seal(publicKey, password string, plaintext []byte) (string, error) {
	k, err := NewKey(publicKey, password)
	if err != nil {
		return "", err
	}
	h, _ := DecodeB64(k.header)
	body, comp := compress(plaintext)
	h[0] |= comp
	return FullPrefix + Encode(append(h, sealRandomAAD(k.content, body, h)...)), nil
}

// IsSealed reports whether value is a FullPrefix text.
func IsSealed(value string) bool {
	_, ok := CutPrefix(value)
	return ok
}

// Open opens a FullPrefix text (the prefix may be left out) with the app private key, or with
// password when it is not empty.
func Open(value, password string) ([]byte, error) {
	rest, _ := CutPrefix(value)
	raw, err := DecodeB64(rest)
	if err != nil {
		return nil, ErrCorrupt
	}
	return OpenBytes(raw, password)
}

// OpenBytes opens the bytes of a sealed text (header | nonce | ciphertext).
func OpenBytes(raw []byte, password string) ([]byte, error) {
	if len(raw) < HeaderLen {
		return nil, ErrCorrupt
	}
	if raw[0]&flagEnvelope != 0 {
		return nil, ErrNeedOpeningPassword // OpenEnvelope opens it
	}
	headerLen := HeaderLen
	if raw[0]&flagPassword != 0 {
		headerLen = HeaderWithPasswordLen
	}
	if len(raw) < headerLen {
		return nil, ErrCorrupt
	}
	h := raw[:headerLen]
	// the compression bits are not part of the key header
	keyHeader := append([]byte{h[0] &^ compMask}, h[1:]...)
	k, err := openHeaderBytes(keyHeader, password)
	if err != nil {
		return nil, err
	}
	body, err := openRandomAAD(k, raw[headerLen:], h)
	if err != nil {
		if password == "" {
			// the key is derived, not checked by itself: another app key fails here, the likelier
			// cause than damage
			return nil, ErrNoPrivateKey
		}
		return nil, ErrCorrupt
	}
	return decompress(body, h[0]&compMask)
}

func compress(content []byte) ([]byte, byte) {
	best, comp := content, byte(0)
	var d bytes.Buffer
	if w, err := flate.NewWriter(&d, flate.BestCompression); err == nil {
		w.Write(content)
		w.Close()
		if d.Len() < len(best) {
			best, comp = d.Bytes(), compDeflate
		}
	}
	var b bytes.Buffer
	w := brotli.NewWriterLevel(&b, brotli.BestCompression)
	w.Write(content)
	w.Close()
	if b.Len() < len(best) {
		best, comp = b.Bytes(), compBrotli
	}
	return best, comp
}

func decompress(body []byte, comp byte) ([]byte, error) {
	var r io.Reader
	switch comp {
	case 0:
		return body, nil
	case compDeflate:
		r = flate.NewReader(bytes.NewReader(body))
	case compBrotli:
		r = brotli.NewReader(bytes.NewReader(body))
	default:
		return nil, ErrCorrupt
	}
	out, err := io.ReadAll(io.LimitReader(r, MaxSealedSize+1))
	if err != nil || len(out) > MaxSealedSize {
		return nil, ErrCorrupt
	}
	return out, nil
}

// TryDecrypt opens a FullPrefix text with the app private key. ok is false when value is not one,
// or this build cannot open it: use it as it is.
func TryDecrypt(value string) (plaintext []byte, ok bool) {
	if !IsSealed(value) {
		return nil, false
	}
	plain, err := Open(value, "")
	return plain, err == nil
}

// contentKey is the content key of an exchange between priv and pub; ephPub and appPub bind it to
// both public keys.
func contentKey(priv *ecdh.PrivateKey, pub *ecdh.PublicKey, ephPub, appPub []byte) ([]byte, error) {
	shared, err := priv.ECDH(pub)
	if err != nil {
		return nil, ErrCorrupt
	}
	salt := append(append([]byte{}, ephPub...), appPub...)
	return hkdf.Key(sha256.New, shared, salt, contentKeyInfo, contentKeyLen)
}

func passwordKey(password string, salt []byte) []byte {
	return argon2.IDKey([]byte(password), salt, argonTime, argonMemoryKiB, argonThreads, chacha20poly1305.KeySize)
}

// seal with a zero nonce: every wrap key is used once.
func seal(key, plain, aad []byte) []byte {
	a, _ := chacha20poly1305.New(key)
	return a.Seal(nil, make([]byte, a.NonceSize()), plain, aad)
}

func open(key, ct, aad []byte) ([]byte, error) {
	a, _ := chacha20poly1305.New(key)
	return a.Open(nil, make([]byte, a.NonceSize()), ct, aad)
}

// SealRandom encrypts with a content key and a random nonce: nonce | ciphertext | tag.
func SealRandom(key, plain []byte) []byte { return sealRandomAAD(key, plain, nil) }

// OpenRandom opens what SealRandom made.
func OpenRandom(key, data []byte) ([]byte, error) { return openRandomAAD(key, data, nil) }

func sealRandomAAD(key, plain, aad []byte) []byte {
	a, _ := chacha20poly1305.New(key)
	nonce := make([]byte, a.NonceSize())
	rand.Read(nonce)
	return a.Seal(nonce, nonce, plain, aad)
}

func openRandomAAD(key, data, aad []byte) ([]byte, error) {
	a, _ := chacha20poly1305.New(key)
	if len(data) < a.NonceSize()+a.Overhead() {
		return nil, ErrCorrupt
	}
	return a.Open(nil, data[:a.NonceSize()], data[a.NonceSize():], aad)
}

// Encode is base64url without padding, the encoding of keys, headers and sealed data.
func Encode(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DecodeB64 decodes base64url or standard base64, with or without padding.
func DecodeB64(s string) ([]byte, error) {
	s = strings.TrimRight(strings.TrimSpace(s), "=")
	if b, err := base64.RawURLEncoding.DecodeString(s); err == nil {
		return b, nil
	}
	return base64.RawStdEncoding.DecodeString(s)
}

// SetPrivateKeyForTest sets the app key pair; for tests only.
func SetPrivateKeyForTest(private, public string) (restore func()) {
	oldPriv, oldPub := privateKey, PublicKey
	privateKey, PublicKey = private, public
	return func() { privateKey, PublicKey = oldPriv, oldPub }
}
