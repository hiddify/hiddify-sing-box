package juicity

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	stdTLS "crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	aTLS "github.com/sagernet/sing/common/tls"

	"github.com/stretchr/testify/require"
)

// hStdTLS is the smallest TLS configuration the client needs.
type hStdTLS struct{ config *stdTLS.Config }

func (c *hStdTLS) ServerName() string                      { return c.config.ServerName }
func (c *hStdTLS) SetServerName(name string)               { c.config.ServerName = name }
func (c *hStdTLS) NextProtos() []string                    { return c.config.NextProtos }
func (c *hStdTLS) SetNextProtos(protocols []string)        { c.config.NextProtos = protocols }
func (c *hStdTLS) HandshakeTimeout() time.Duration         { return 0 }
func (c *hStdTLS) SetHandshakeTimeout(time.Duration)       {}
func (c *hStdTLS) STDConfig() (*stdTLS.Config, error)      { return c.config, nil }
func (c *hStdTLS) Client(conn net.Conn) (aTLS.Conn, error) { return stdTLS.Client(conn, c.config), nil }
func (c *hStdTLS) Clone() aTLS.Config                      { return &hStdTLS{c.config.Clone()} }

// hClosedDialer tells when the socket it opened is closed.
type hClosedDialer struct {
	N.Dialer
	closed chan struct{}
}

type hClosedConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (d *hClosedDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return &hClosedConn{Conn: conn, closed: d.closed}, nil
}

func (c *hClosedConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// A QUIC connection that the server ends (a wrong password, a restart) closes its socket: behind a
// detour, each one left its stream open there.
func TestH_JuicityEndedConnectionClosesItsSocket(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	listener, err := quic.ListenAddr("127.0.0.1:0", &stdTLS.Config{
		Certificates: []stdTLS.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}},
		NextProtos:   []string{ALPN},
	}, nil)
	require.NoError(t, err)
	defer listener.Close()
	dialer := &hClosedDialer{Dialer: N.SystemDialer, closed: make(chan struct{})}
	client, err := NewClient(ClientOptions{
		Context:       t.Context(),
		Dialer:        dialer,
		ServerAddress: M.SocksaddrFromNet(listener.Addr()),
		TLSConfig:     &hStdTLS{&stdTLS.Config{InsecureSkipVerify: true, NextProtos: []string{ALPN}}},
	})
	require.NoError(t, err)
	defer client.CloseWithError(net.ErrClosed)
	_, _, err = client.openStream(t.Context(), false)
	require.NoError(t, err)
	server, err := listener.Accept(t.Context())
	require.NoError(t, err)
	select {
	case <-dialer.closed:
		t.Fatal("closed while in use")
	case <-time.After(50 * time.Millisecond):
	}
	require.NoError(t, server.CloseWithError(0, ""))
	select {
	case <-dialer.closed:
	case <-time.After(5 * time.Second):
		t.Fatal("the socket stays open")
	}
}
