package shadowquic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/inbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/listener"
	"github.com/sagernet/sing-box/common/uot"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/shadowquic"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	quic "github.com/metacubex/jls-quic-go"
	tls "github.com/metacubex/jls-tls"
)

func RegisterInbound(registry *inbound.Registry) {
	inbound.Register[option.ShadowQUICInboundOptions](registry, C.TypeShadowQUIC, NewInbound)
}

type Inbound struct {
	inbound.Adapter
	router   adapter.ConnectionRouterEx
	logger   log.ContextLogger
	listener *listener.Listener
	service  *shadowquic.Service
}

func NewInbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.ShadowQUICInboundOptions) (adapter.Inbound, error) {
	if len(options.Users) == 0 {
		return nil, E.New("missing users")
	}
	users := make([]tls.JLSUser, 0, len(options.Users))
	for index, user := range options.Users {
		if user.Username == "" || user.Password == "" {
			return nil, E.New("missing username or password for user ", index)
		}
		users = append(users, tls.JLSUser{Username: user.Username, Password: user.Password})
	}
	upstream := options.JLSUpstream
	if upstream.Address == "" {
		return nil, E.New("missing jls_upstream.address: the site the server imitates, as host:port")
	}
	upstreamAddress := M.ParseSocksaddr(upstream.Address)
	if !upstreamAddress.IsValid() || upstreamAddress.Port == 0 {
		return nil, E.New("invalid jls_upstream.address: ", upstream.Address, ", use host:port")
	}
	serverName := upstream.ServerName
	if serverName == "" && upstreamAddress.IsFqdn() {
		serverName = upstreamAddress.Fqdn
	}
	upstreamDialer, err := dialer.New(ctx, option.DialerOptions{Detour: upstream.Detour}, upstreamAddress.IsFqdn())
	if err != nil {
		return nil, E.Cause(err, "jls_upstream")
	}
	// JLS authenticates both sides, so this certificate only carries the handshake: no client
	// checks it.
	certificate, err := randomCertificate()
	if err != nil {
		return nil, err
	}
	alpn := []string(options.ALPN)
	if len(alpn) == 0 {
		alpn = []string{"h3"}
	}
	idleTimeout := time.Duration(options.IdleTimeout)
	if idleTimeout == 0 {
		idleTimeout = 30 * time.Second
	}
	tlsConfig := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate},
		NextProtos:   alpn,
		JLSConfig: &tls.JLSConfig{
			Enable:     true,
			Users:      users,
			ServerName: serverName,
		},
	}
	quicConfig := &quic.Config{
		Versions: []quic.Version{quic.Version1},
		JLSConfig: &quic.JLSConfig{
			UpstreamAddr: upstream.Address,
			PacketDialer: func(ctx context.Context, network, address string) (net.PacketConn, net.Addr, error) {
				conn, err := upstreamDialer.DialContext(ctx, N.NetworkUDP, M.ParseSocksaddr(address))
				if err != nil {
					return nil, nil, err
				}
				return bufio.NewUnbindPacketConn(conn), conn.RemoteAddr(), nil
			},
		},
		MaxIdleTimeout:  idleTimeout,
		EnableDatagrams: true,
		Allow0RTT:       options.ZeroRTTHandshake,
	}
	inbound := &Inbound{
		Adapter: inbound.NewAdapter(C.TypeShadowQUIC, tag),
		router:  uot.NewRouter(router, logger),
		logger:  logger,
		listener: listener.New(listener.Options{
			Context: ctx,
			Logger:  logger,
			Listen:  options.ListenOptions,
		}),
	}
	inbound.service, err = shadowquic.NewService(shadowquic.ServiceOptions{
		Context:           ctx,
		Logger:            logger,
		TLSConfig:         tlsConfig,
		QUICConfig:        quicConfig,
		CongestionControl: options.CongestionControl,
		Handler:           inbound,
	})
	if err != nil {
		return nil, err
	}
	return inbound, nil
}

func randomCertificate() (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, err
	}
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

func (h *Inbound) NewConnectionEx(ctx context.Context, conn net.Conn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	metadata := h.metadata(ctx, source, destination)
	h.logger.InfoContext(ctx, "inbound connection from ", metadata.Source)
	h.logger.InfoContext(ctx, "[", metadata.User, "] inbound connection to ", metadata.Destination)
	h.router.RouteConnectionEx(ctx, conn, metadata, onClose)
}

func (h *Inbound) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	ctx = log.ContextWithNewID(ctx)
	metadata := h.metadata(ctx, source, destination)
	h.logger.InfoContext(ctx, "inbound packet connection from ", metadata.Source)
	h.logger.InfoContext(ctx, "[", metadata.User, "] inbound packet connection to ", metadata.Destination)
	h.router.RoutePacketConnectionEx(ctx, conn, metadata, onClose)
}

func (h *Inbound) metadata(ctx context.Context, source M.Socksaddr, destination M.Socksaddr) adapter.InboundContext {
	var metadata adapter.InboundContext
	metadata.Inbound = h.Tag()
	metadata.InboundType = h.Type()
	//nolint:staticcheck
	metadata.InboundDetour = h.listener.ListenOptions().Detour
	//nolint:staticcheck
	metadata.OriginDestination = h.listener.UDPAddr()
	metadata.Source = source
	metadata.Destination = destination
	metadata.User, _ = auth.UserFromContext[string](ctx)
	return metadata
}

func (h *Inbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	packetConn, err := h.listener.ListenUDP()
	if err != nil {
		return err
	}
	scope.Add(h.listener.Close)
	if err = h.service.Start(packetConn); err != nil {
		return err
	}
	scope.Add(h.service.Close)
	return nil
}
