//go:build with_utls

package tls

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/mldsa" //H
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	mRand "math/rand"
	"net"
	"net/http"
	"reflect"
	"strings"
	"time"
	"unsafe"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/sunset" //H
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/debug"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	aTLS "github.com/sagernet/sing/common/tls"

	utls "github.com/metacubex/utls"
	"golang.org/x/crypto/hkdf"
)

var _ ConfigCompat = (*RealityClientConfig)(nil)

type RealityClientConfig struct {
	ctx       context.Context
	uClient   *UTLSClientConfig
	publicKey []byte
	shortID   [8]byte
	classical bool                 //H: key_share "classical", no X25519MLKEM768
	auto      *realityKeyShareAuto //H: key_share "auto": classical, tested once, when hybrid handshakes get no answer
	logger    logger.ContextLogger //H
	mldsa65   *mldsa.PublicKey     //H: mldsa65_verify, see h_reality_mldsa65.go
}

func NewRealityClient(ctx context.Context, logger logger.ContextLogger, serverAddress string, options option.OutboundTLSOptions) (Config, error) {
	return newRealityClient(ctx, logger, serverAddress, options, false)
}

func newRealityClient(ctx context.Context, logger logger.ContextLogger, serverAddress string, options option.OutboundTLSOptions, allowEmptyServerName bool) (Config, error) {
	if options.UTLS.IsUnsafe() {
		return nil, E.New("fingerprint unsafe is not supported by reality: reality requires uTLS")
	}
	if !options.UTLS.UsesUTLS() {
		return nil, E.New("uTLS is required by reality client")
	}
	if options.Spoof != "" || options.SpoofMethod != "" {
		return nil, E.New("spoof is unsupported in reality")
	}

	uClient, err := newUTLSClient(ctx, logger, serverAddress, options, allowEmptyServerName, nil, false)
	if err != nil {
		return nil, err
	}

	publicKey, err := base64.RawURLEncoding.DecodeString(options.Reality.PublicKey)
	if err != nil {
		return nil, E.Cause(err, "decode public_key")
	}
	if len(publicKey) != 32 {
		return nil, E.New("invalid public_key")
	}
	if len(options.Reality.ShortID) > 16 { //H: hex.Decode panics when the input does not fit in 8 bytes
		return nil, E.New("invalid short_id: longer than 16 hex digits") //H
	} //H
	var shortID [8]byte
	decodedLen, err := hex.Decode(shortID[:], []byte(options.Reality.ShortID))
	if err != nil {
		return nil, E.Cause(err, "decode short_id")
	}
	if decodedLen > 8 {
		return nil, E.New("invalid short_id")
	}

	var classical bool                                             //H: key_share
	var auto *realityKeyShareAuto                                  //H
	switch realityKeyShare(options.Reality.KeyShare, time.Now()) { //H
	case "hybrid": //H
	case "auto": //H
		auto = realityKeyShareAutoFor(serverAddress, options.ServerName, publicKey)                       //H
		sunset.Watch(ctx, sunset.RealityClassicalKeyShare, func() bool { return auto.useClassical(ctx) }) //H: the app warns that the server needs an upgrade
	case "classical":
		classical = true
	default:
		return nil, E.New("unknown reality key_share: ", options.Reality.KeyShare, ` (expected "hybrid", "classical" or "auto")`) //H
	}
	mldsa65, err := hRealityMldsa65Verify(options.Reality) //H
	if err != nil {                                        //H
		return nil, err //H
	} //H
	var config Config = &RealityClientConfig{ctx, uClient.(*UTLSClientConfig), publicKey, shortID, classical, auto, logger, mldsa65} //H
	if options.KernelRx || options.KernelTx {
		if !C.IsLinux {
			return nil, E.New("kTLS is only supported on Linux")
		}
		config = &KTLSClientConfig{
			Config:   config,
			logger:   logger,
			kernelTx: options.KernelTx,
			kernelRx: options.KernelRx,
		}
	}
	return config, nil
}

func (e *RealityClientConfig) ServerName() string {
	return e.uClient.ServerName()
}

func (e *RealityClientConfig) SetServerName(serverName string) {
	e.uClient.SetServerName(serverName)
}

func (e *RealityClientConfig) NextProtos() []string {
	return e.uClient.NextProtos()
}

func (e *RealityClientConfig) SetNextProtos(nextProto []string) {
	e.uClient.SetNextProtos(nextProto)
}

func (e *RealityClientConfig) HandshakeTimeout() time.Duration {
	return e.uClient.HandshakeTimeout()
}

func (e *RealityClientConfig) SetHandshakeTimeout(timeout time.Duration) {
	e.uClient.SetHandshakeTimeout(timeout)
}

func (e *RealityClientConfig) STDConfig() (*STDConfig, error) {
	return nil, E.New("unsupported usage for reality")
}

func (e *RealityClientConfig) Client(conn net.Conn) (Conn, error) {
	return ClientHandshake(context.Background(), conn, e)
}

// H: realityClientVersion is the Xray version reported to REALITY servers. Servers compare it
// with their minClientVer (Xray v26.7 applied 26.3.27 when unset), so it follows Xray's latest
// release instead of sing-box's own version, which those servers reject.
var realityClientVersion = [3]byte{26, 10, 17}

func (e *RealityClientConfig) ClientHandshake(ctx context.Context, conn net.Conn) (aTLS.Conn, error) { //H
	if e.auto == nil { //H
		return e.clientHandshake(ctx, conn, e.classical) //H
	} //H
	classical := e.auto.useClassical(e.ctx)                 //H
	tlsConn, err := e.clientHandshake(ctx, conn, classical) //H
	e.auto.report(ctx, e.ctx, e.logger, classical, err)     //H
	return tlsConn, err                                     //H
} //H

func (e *RealityClientConfig) clientHandshake(ctx context.Context, conn net.Conn, classical bool) (aTLS.Conn, error) { //H
	conn, err := e.uClient.clientHello.wrapConn(ctx, conn) //H: fragment and spoof, also for REALITY
	if err != nil {                                        //H
		return nil, err //H
	} //H
	uConfig := e.uClient.config.Clone()
	var nowTime time.Time
	if uConfig.Time != nil {
		nowTime = uConfig.Time()
	} else {
		nowTime = time.Now()
	}
	verifier := &realityVerifier{
		serverName:  e.uClient.ServerName(),
		rootCAs:     uConfig.RootCAs,
		currentTime: nowTime,
		mldsa65:     e.mldsa65, //H
	}
	uConfig.InsecureSkipVerify = true
	uConfig.SessionTicketsDisabled = true
	uConfig.DynamicRecordSizingDisabled = true //H: a browser does not start with small records
	uConfig.VerifyPeerCertificate = verifier.VerifyPeerCertificate
	// H: the fingerprint is changed to pass both older and v26.10+ Xray servers (see
	// realityClientHelloSpec). The auth key comes from the X25519 share (KeyShareKeys.Ecdhe),
	// which REALITY servers check first, as Xray's own client does.
	spec, err := realityClientHelloSpec(e.uClient.id, uConfig, classical) //H
	if err != nil {
		return nil, err
	}
	hEmbedDecoy(conn, e.uClient.id, spec) //H
	uConn := utls.UClient(conn, uConfig, utls.HelloCustom)
	verifier.UConn = uConn
	err = uConn.ApplyPreset(spec)
	if err != nil {
		return nil, err
	}
	err = uConn.BuildHandshakeState()
	if err != nil {
		return nil, err
	}

	hello := uConn.HandshakeState.Hello
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:], hello.SessionId)

	copy(hello.SessionId[:3], realityClientVersion[:]) //H
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(nowTime.Unix()))
	copy(hello.SessionId[8:], e.shortID[:])
	if debug.Enabled {
		fmt.Printf("REALITY hello.sessionId[:16]: %v\n", hello.SessionId[:16])
	}
	publicKey, err := ecdh.X25519().NewPublicKey(e.publicKey)
	if err != nil {
		return nil, err
	}
	keyShareKeys := uConn.HandshakeState.State13.KeyShareKeys
	if keyShareKeys == nil {
		return nil, E.New("nil KeyShareKeys")
	}
	ecdheKey := keyShareKeys.Ecdhe
	if ecdheKey == nil {
		return nil, E.New("nil ecdheKey")
	}
	authKey, err := ecdheKey.ECDH(publicKey)
	if err != nil {
		return nil, err
	}
	if authKey == nil {
		return nil, E.New("nil auth_key")
	}
	verifier.authKey = authKey
	_, err = hkdf.New(sha256.New, authKey, hello.Random[:20], []byte("REALITY")).Read(authKey)
	if err != nil {
		return nil, err
	}
	aesBlock, _ := aes.NewCipher(authKey)
	aesGcmCipher, _ := cipher.NewGCM(aesBlock)
	aesGcmCipher.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)
	if debug.Enabled {
		fmt.Printf("REALITY hello.sessionId: %v\n", hello.SessionId)
		fmt.Printf("REALITY uConn.AuthKey: %v\n", authKey)
	}

	err = uConn.HandshakeContext(ctx)
	if err != nil {
		return nil, err
	}

	if debug.Enabled {
		fmt.Printf("REALITY Conn.Verified: %v\n", verifier.verified)
	}

	clientConn := &realityClientConnWrapper{uConn}
	if !verifier.verified {
		go realityClientFallback(e.ctx, e.HandshakeTimeout(), clientConn, e.uClient.ServerName(), e.uClient.id)
		return nil, fmt.Errorf("%w: %w", errRealityVerificationFailed, errRealityRejected) //H: says why
	}

	return clientConn, nil
}

func realityClientFallback(ctx context.Context, timeout time.Duration, uConn Conn, serverName string, fingerprint utls.ClientHelloID) {
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}
	defer uConn.Close()
	stop := context.AfterFunc(ctx, func() {
		uConn.Close()
	})
	defer stop()
	serverAddress := M.ParseSocksaddrHostPort(serverName, 443)
	host := serverAddress.AddrString()
	if serverAddress.IsIPv6() {
		host = "[" + host + "]"
	}
	request, err := http.NewRequestWithContext(ctx, "GET", "https://"+host, nil)
	if err != nil {
		return
	}
	request.Header.Set("User-Agent", fingerprint.Client)
	request.AddCookie(&http.Cookie{Name: "padding", Value: strings.Repeat("0", mRand.Intn(32)+30)})
	var protocols http.Protocols
	if uConn.ConnectionState().NegotiatedProtocol == "h2" {
		protocols.SetHTTP2(true)
		protocols.SetUnencryptedHTTP2(true)
	} else {
		protocols.SetHTTP1(true)
	}
	transport := http.Transport{
		Protocols: &protocols,
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			return uConn, nil
		},
	}
	clientConn, err := transport.NewClientConn(ctx, "https", serverAddress.String())
	if err != nil {
		return
	}
	defer clientConn.Close()
	response, err := clientConn.RoundTrip(request)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, response.Body)
	response.Body.Close()
}

func (e *RealityClientConfig) Clone() Config {
	return &RealityClientConfig{
		e.ctx,
		e.uClient.Clone().(*UTLSClientConfig),
		e.publicKey,
		e.shortID,
		e.classical, //H
		e.auto,      //H: shared, so the clones learn together
		e.logger,    //H
		e.mldsa65,   //H
	}
}

type realityVerifier struct {
	*utls.UConn
	serverName  string
	rootCAs     *x509.CertPool
	currentTime time.Time
	authKey     []byte
	verified    bool
	mldsa65     *mldsa.PublicKey //H
}

func (c *realityVerifier) VerifyPeerCertificate(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
	p, _ := reflect.TypeFor[utls.Conn]().FieldByName("peerCertificates")
	certs := *(*([]*x509.Certificate))(unsafe.Add(unsafe.Pointer(c.Conn), p.Offset))
	if pub, ok := certs[0].PublicKey.(ed25519.PublicKey); ok {
		h := hmac.New(sha512.New, c.authKey)
		h.Write(pub)
		if bytes.Equal(h.Sum(nil), certs[0].Signature) {
			if err := c.verifyMldsa65(h, certs[0]); err != nil { //H
				return err //H
			} //H
			c.verified = true
			return nil
		}
	}
	opts := x509.VerifyOptions{
		Roots:         c.rootCAs,
		CurrentTime:   c.currentTime,
		DNSName:       c.serverName,
		Intermediates: x509.NewCertPool(),
	}
	for _, cert := range certs[1:] {
		opts.Intermediates.AddCert(cert)
	}
	if _, err := certs[0].Verify(opts); err != nil {
		// H: not "x509: certificate is valid for ...", which reads as a certificate problem of the
		// link: the site that answered is the camouflage one. Not errRealityVerificationFailed
		// either, since the handshake is aborted and the dialer must close the connection.
		return fmt.Errorf("reality: %w: %w", errRealityRejected, err) //H
	}
	return nil
}

type realityClientConnWrapper struct {
	*utls.UConn
}

func (c *realityClientConnWrapper) ConnectionState() tls.ConnectionState {
	state := c.Conn.ConnectionState()
	//nolint:staticcheck
	return tls.ConnectionState{
		Version:                     state.Version,
		HandshakeComplete:           state.HandshakeComplete,
		DidResume:                   state.DidResume,
		CipherSuite:                 state.CipherSuite,
		NegotiatedProtocol:          state.NegotiatedProtocol,
		NegotiatedProtocolIsMutual:  state.NegotiatedProtocolIsMutual,
		ServerName:                  state.ServerName,
		PeerCertificates:            state.PeerCertificates,
		VerifiedChains:              state.VerifiedChains,
		SignedCertificateTimestamps: state.SignedCertificateTimestamps,
		OCSPResponse:                state.OCSPResponse,
		TLSUnique:                   state.TLSUnique,
	}
}

func (c *realityClientConnWrapper) Upstream() any {
	return c.UConn
}

// Due to low implementation quality, the reality server intercepted half close and caused memory leaks.
// We fixed it by calling Close() directly.
func (c *realityClientConnWrapper) CloseWrite() error {
	return c.Close()
}

func (c *realityClientConnWrapper) ReaderReplaceable() bool {
	return true
}

func (c *realityClientConnWrapper) WriterReplaceable() bool {
	return false
}

// IsReality reports whether a client config is REALITY. //H
func IsReality(config Config) bool {
	_, isReality := config.(*RealityClientConfig)
	return isReality
}
