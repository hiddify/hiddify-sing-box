package masque

import (
	"context"
	"net"
	"net/http"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/quic-go/http3"
	qtls "github.com/sagernet/sing-quic"
	aTLS "github.com/sagernet/sing/common/tls"
)

// connectionIDLength is the length of this side's QUIC connection ID, that of Cloudflare's own
// client. With none, as quic-go does for a socket with one connection, Cloudflare's edge ends some
// connections with PROTOCOL_VIOLATION at CONNECT-IP: from a fifth to half of them in usque's
// measurements (Diniboy1123/usque@6aa03fc).
const connectionIDLength = 20

// withoutConnectionIDKey marks the context of a connect with TunnelOptions.DisableConnectionID.
type withoutConnectionIDKey struct{}

// connectionIDContext is ctx for the connects of the tunnel, which says whether they have a
// connection ID.
func (e *Tunnel) connectionIDContext(ctx context.Context) context.Context {
	if !e.options.DisableConnectionID {
		return ctx
	}
	return context.WithValue(ctx, withoutConnectionIDKey{}, true)
}

// connectionIDLengthOf is the length of the connection ID of a connect with ctx; 0 leaves it to
// quic-go.
func connectionIDLengthOf(ctx context.Context) int {
	if ctx.Value(withoutConnectionIDKey{}) != nil {
		return 0
	}
	return connectionIDLength
}

// connectionIDConfig is a TLS config whose QUIC connections have a connection ID.
type connectionIDConfig struct {
	aTLS.Config
}

var _ qtls.Config = connectionIDConfig{}

func (c connectionIDConfig) Dial(ctx context.Context, conn net.Conn, config *quic.Config, codec quic.PacketCodec) (*quic.Conn, error) {
	return c.dial(ctx, quic.WrapConnected(conn), conn.RemoteAddr(), config, codec, false)
}

func (c connectionIDConfig) DialEarly(ctx context.Context, conn net.Conn, config *quic.Config, codec quic.PacketCodec) (*quic.Conn, error) {
	return c.dial(ctx, quic.WrapConnected(conn), conn.RemoteAddr(), config, codec, true)
}

func (c connectionIDConfig) CreateTransport(conn net.Conn, quicConnPtr **quic.Conn, quicConfig *quic.Config, codec quic.PacketCodec) http.RoundTripper {
	return c.CreatePacketTransport(quic.WrapConnected(conn), conn.RemoteAddr(), quicConnPtr, quicConfig, codec)
}

func (c connectionIDConfig) CreatePacketTransport(conn net.PacketConn, remoteAddr net.Addr, quicConnPtr **quic.Conn, quicConfig *quic.Config, codec quic.PacketCodec) http.RoundTripper {
	return &http3.Transport{
		QUICConfig: quicConfig,
		Dial: func(ctx context.Context, _ string, _ *aTLS.STDConfig, config *quic.Config) (*quic.Conn, error) {
			quicConn, err := c.dial(ctx, conn, remoteAddr, config, codec, true)
			if err != nil {
				return nil, err
			}
			*quicConnPtr = quicConn
			return quicConn, nil
		},
	}
}

func (c connectionIDConfig) dial(ctx context.Context, conn net.PacketConn, remoteAddr net.Addr, config *quic.Config, codec quic.PacketCodec, early bool) (*quic.Conn, error) {
	stdConfig, err := c.STDConfig()
	if err != nil {
		return nil, err
	}
	transport := &quic.Transport{Conn: conn, PacketCodec: codec, ConnectionIDLength: connectionIDLength}
	transport.SetSingleUse(true) // it ends with its connection
	dial := transport.Dial
	if early {
		dial = transport.DialEarly
	}
	quicConn, err := dial(ctx, remoteAddr, stdConfig, config)
	if err != nil {
		_ = transport.Close()
		return nil, err
	}
	return quicConn, nil
}

// withConnectionID gives the QUIC connections of config a connection ID, unless config dials QUIC
// itself or the connect has none.
func withConnectionID(ctx context.Context, config aTLS.Config) aTLS.Config {
	if connectionIDLengthOf(ctx) == 0 {
		return config
	}
	if _, dialsQUIC := config.(qtls.Config); dialsQUIC {
		return config
	}
	return connectionIDConfig{config}
}
