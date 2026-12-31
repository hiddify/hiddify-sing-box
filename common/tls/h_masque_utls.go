//go:build with_utls

package tls

import (
	"context"
	"crypto/tls"
	"net"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"

	utls "github.com/metacubex/utls"
)

// H: masqueUTLSConfig sends the ClientHello of a browser on the HTTP/2 connections of a MASQUE tunnel, as GFW-knocker's
// Xray-core does (hiddify-core#317). HTTP/3 takes the TLS configuration out of it and is as before.
type masqueUTLSConfig struct {
	Config
	ctx         context.Context
	id          utls.ClientHelloID
	clientHello clientHelloOptions
}

func newMASQUEUTLSClient(ctx context.Context, logger logger.ContextLogger, config Config, clientHello clientHelloOptions, fingerprint string, ech bool) (Config, error) {
	id, err := uTLSClientHelloID(fingerprint)
	if err != nil {
		return nil, err
	}
	if ech {
		id = hECHClientHelloID(logger, fingerprint, id)
	}
	return &masqueUTLSConfig{Config: config, ctx: ctx, id: id, clientHello: clientHello}, nil
}

func (c *masqueUTLSConfig) Clone() Config {
	cloned := *c
	cloned.Config = c.Config.Clone()
	return &cloned
}

func (c *masqueUTLSConfig) SetECHConfigList(list []byte) {
	if capable, isCapable := c.Config.(interface{ SetECHConfigList([]byte) }); isCapable {
		capable.SetECHConfigList(list)
	}
}

func (c *masqueUTLSConfig) Client(conn net.Conn) (Conn, error) {
	if !slices.Contains(c.NextProtos(), "h2") {
		return c.Config.Client(conn)
	}
	std, err := c.Config.STDConfig()
	if err != nil {
		return nil, err
	}
	config := &utls.Config{
		Time:                           std.Time,
		ServerName:                     std.ServerName,
		InsecureSkipVerify:             std.InsecureSkipVerify, // the key is pinned
		VerifyPeerCertificate:          std.VerifyPeerCertificate,
		EncryptedClientHelloConfigList: std.EncryptedClientHelloConfigList,
	}
	if verify := std.EncryptedClientHelloRejectionVerify; verify != nil {
		config.EncryptedClientHelloRejectionVerify = func(utls.ConnectionState) error { return verify(tls.ConnectionState{}) }
	}
	for _, certificate := range std.Certificates {
		config.Certificates = append(config.Certificates, utls.Certificate{Certificate: certificate.Certificate, PrivateKey: certificate.PrivateKey})
	}
	if len(config.Certificates) == 0 {
		return nil, E.New("missing the client certificate")
	}
	client := &UTLSClientConfig{ctx: c.ctx, config: config, serverName: c.ServerName(), id: c.id, clientHello: c.clientHello}
	client.SetNextProtos([]string{"h2"})
	return client.Client(conn)
}
