package masque

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	stdTLS "crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"strings"
	"time"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// A masque-server endpoint whose users have a public_key takes the clients that Cloudflare's WARP takes: a device is
// known by the key of its client certificate. It is the MASQUE inbound of GFW-knocker's Xray-core
// (https://github.com/GFW-knocker/Xray-core, proxy/masque/server.go at ca5aa6c5e93f) on the server that was here.

// serverKeys are the users known by a key, by the SHA-256 of its SubjectPublicKeyInfo.
type serverKeys map[[sha256.Size]byte]string

// user is the user whose key the client certificate has. TLS made sure that the client has the private key; the
// certificate itself says nothing.
func (k serverKeys) user(state *stdTLS.ConnectionState) (string, bool) {
	if state == nil || !state.HandshakeComplete || len(state.PeerCertificates) == 0 {
		return "", false
	}
	username, known := k[sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)]
	return username, known
}

// prepareServerKeys reads the keys, and changes options so that the server asks its clients for a certificate and has
// one itself. A user without a name gets the start of the key's hash as one.
func prepareServerKeys(options *option.MASQUEServerEndpointOptions) (serverKeys, error) {
	keys := serverKeys{}
	users := append([]option.MASQUEServerUser(nil), options.Users...)
	for i, user := range users {
		if user.PublicKey == "" {
			continue
		}
		hash, err := publicKeyHash(user.PublicKey)
		if err != nil {
			return nil, E.Cause(err, "users[", i, "].public_key")
		}
		if other, taken := keys[hash]; taken {
			return nil, E.New("users[", i, "].public_key is the one of ", other, " too")
		}
		if user.Username == "" {
			users[i].Username = hex.EncodeToString(hash[:4])
		}
		keys[hash] = users[i].Username
	}
	options.Users = users
	if options.PrivateKey == "" && len(keys) == 0 {
		return nil, nil
	}
	tlsOptions := new(option.InboundTLSOptions)
	if options.TLS != nil {
		copied := *options.TLS
		tlsOptions = &copied
	}
	if options.PrivateKey != "" {
		if len(tlsOptions.Certificate) > 0 || tlsOptions.CertificatePath != "" || tlsOptions.CertificateProvider != nil || tlsOptions.ACME != nil {
			return nil, E.New("private_key makes a certificate, and tls has one already")
		}
		key, err := parsePrivateKey(options.PrivateKey)
		if err != nil {
			return nil, E.Cause(err, "private_key")
		}
		certificatePEM, keyPEM, err := serverCertificate(key)
		if err != nil {
			return nil, E.Cause(err, "make a certificate")
		}
		tlsOptions.Enabled = true
		tlsOptions.Certificate, tlsOptions.Key = []string{certificatePEM}, []string{keyPEM}
	}
	if len(keys) > 0 {
		if !tlsOptions.Enabled {
			return nil, E.New("users with a public_key need TLS: set private_key, or a certificate in tls")
		}
		if tlsOptions.ClientAuthentication == option.ClientAuthType(stdTLS.NoClientCert) {
			tlsOptions.ClientAuthentication = option.ClientAuthType(stdTLS.RequestClientCert)
		}
	}
	options.TLS = tlsOptions
	return keys, nil
}

// passwordUsers are the users that may log in with a password. One with a key and no password can not: an empty one
// would do.
func passwordUsers(users []option.MASQUEServerUser) []option.MASQUEServerUser {
	var filtered []option.MASQUEServerUser
	for _, user := range users {
		if user.PublicKey == "" || user.Password != "" {
			filtered = append(filtered, user)
		}
	}
	return filtered
}

// decodeKey is the DER of a key in base64 or PEM.
func decodeKey(text string) ([]byte, error) {
	if block, _ := pem.Decode([]byte(text)); block != nil {
		return block.Bytes, nil
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
	if err != nil {
		return nil, E.New("neither PEM nor base64")
	}
	return der, nil
}

func publicKeyHash(text string) (hash [sha256.Size]byte, err error) {
	der, err := decodeKey(text)
	if err != nil {
		return hash, err
	}
	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return hash, err
	}
	key, isECDSA := parsed.(*ecdsa.PublicKey)
	if !isECDSA || key.Curve != elliptic.P256() {
		return hash, E.New("not a P-256 key")
	}
	// encoded again: that is how the certificate has it
	if der, err = x509.MarshalPKIXPublicKey(key); err != nil {
		return hash, err
	}
	return sha256.Sum256(der), nil
}

func parsePrivateKey(text string) (*ecdsa.PrivateKey, error) {
	der, err := decodeKey(text)
	if err != nil {
		return nil, err
	}
	key, err := x509.ParseECPrivateKey(der)
	if err != nil {
		parsed, pkcs8Err := x509.ParsePKCS8PrivateKey(der)
		if pkcs8Err != nil {
			return nil, err
		}
		isECDSA := false
		if key, isECDSA = parsed.(*ecdsa.PrivateKey); !isECDSA {
			return nil, E.New("not an ECDSA key")
		}
	}
	if key.Curve != elliptic.P256() {
		return nil, E.New("not a P-256 key")
	}
	return key, nil
}

// serverCertificate is a certificate of key, which the clients pin: nothing else in it matters.
func serverCertificate(key *ecdsa.PrivateKey) (certificatePEM, keyPEM string, err error) {
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		return "", "", err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "masque"},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate})),
		string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})), nil
}
