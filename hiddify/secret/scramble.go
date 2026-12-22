package secret

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
)

// The build embeds the private key scrambled, so that searching the binary for text (`strings`) does
// not give it: salt (16) | key XOR HKDF-SHA256(salt). It is not encryption: what undoes it is in this
// file and in every build, so it does not stop someone who knows this code. The scrambled key is
// therefore as secret as the key itself: never print it.
const (
	privateKeyLen    = 32
	scrambleSaltLen  = 16
	scrambleKeyInfo  = "hiddify-secret-2 scramble"
	scrambleSaltInfo = "hiddify-secret-2 scramble salt"
)

// ScramblePrivateKey is the form of an app private key that a build embeds. The same key always
// gives the same text, so builds stay reproducible.
func ScramblePrivateKey(private string) (string, error) {
	key, err := DecodeB64(private)
	if err != nil {
		return "", errors.New("the private key is not base64")
	}
	if len(key) != privateKeyLen {
		return "", errors.New("the private key is not an X25519 private key")
	}
	salt, err := hkdf.Key(sha256.New, key, nil, scrambleSaltInfo, scrambleSaltLen)
	if err != nil {
		return "", err
	}
	scrambled, err := scrambleXOR(salt, key)
	if err != nil {
		return "", err
	}
	return Encode(append(salt, scrambled...)), nil
}

// unscramble returns the key of an embedded value: a scrambled key, or a plain one as it is.
func unscramble(raw []byte) ([]byte, error) {
	if len(raw) != scrambleSaltLen+privateKeyLen {
		return raw, nil
	}
	return scrambleXOR(raw[:scrambleSaltLen], raw[scrambleSaltLen:])
}

func scrambleXOR(salt, data []byte) ([]byte, error) {
	mask, err := hkdf.Key(sha256.New, salt, nil, scrambleKeyInfo, privateKeyLen)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(data))
	subtle.XORBytes(out, data, mask)
	return out, nil
}
