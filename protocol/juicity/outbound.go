// Package juicity is the Juicity inbound and outbound (https://github.com/juicity/juicity), on
// the protocol code of transport/juicity. //H
package juicity

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"os"
	"strings"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/tls"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/juicity"
	qtls "github.com/sagernet/sing-quic"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/gofrs/uuid/v5"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.JuicityOutboundOptions](registry, C.TypeJuicity, NewOutbound)
}

var (
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
	_ adapter.IdleConnectionKeeper    = (*Outbound)(nil)
	_ adapter.OutboundWithMultiplex   = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	logger logger.ContextLogger
	client *juicity.Client
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.JuicityOutboundOptions) (adapter.Outbound, error) {
	// Juicity has no mode without TLS, so a missing or disabled tls block still means TLS.
	var tlsOptions option.OutboundTLSOptions
	if options.TLS != nil {
		tlsOptions = *options.TLS
	}
	tlsOptions.Enabled = true
	if len(tlsOptions.ALPN) == 0 {
		tlsOptions.ALPN = []string{juicity.ALPN}
	}
	var pinnedHash []byte
	if options.PinnedCertchainSHA256 != "" {
		var err error
		pinnedHash, err = DecodeCertChainHash(options.PinnedCertchainSHA256)
		if err != nil {
			return nil, err
		}
		// The pin replaces the usual verification, so no server name is needed to build the config.
		tlsOptions.Insecure = true
	}
	tlsConfig, err := tls.NewClientWithOptions(tls.ClientOptions{
		Context:        ctx,
		Logger:         logger,
		ServerAddress:  options.Server,
		Options:        tlsOptions,
		DomainResolver: options.DomainResolver,
	})
	if err != nil {
		return nil, err
	}
	if pinnedHash != nil {
		err = tls.HSetPeerCertificateVerifier(tlsConfig, func(rawCerts [][]byte) error {
			chainHash := juicity.CertChainHash(rawCerts)
			if !bytes.Equal(chainHash, pinnedHash) {
				return E.New("the server's certificate chain does not match pinned_certchain_sha256: its hash is ", base64.URLEncoding.EncodeToString(chainHash))
			}
			return nil
		})
		if err != nil {
			return nil, E.Cause(err, "pinned_certchain_sha256")
		}
	}
	if options.UUID == "" {
		return nil, E.New("missing uuid")
	}
	userUUID, err := uuid.FromString(options.UUID)
	if err != nil {
		return nil, E.Cause(err, "invalid uuid")
	}
	outboundDialer, err := dialer.New(ctx, options.DialerOptions, options.ServerIsDomain())
	if err != nil {
		return nil, err
	}
	client, err := juicity.NewClient(juicity.ClientOptions{
		Context:       ctx,
		Dialer:        dialer.NewSession(outboundDialer),
		ServerAddress: options.ServerOptions.Build(),
		TLSConfig:     tlsConfig,
		QUICOptions: qtls.QUICOptions{
			IdleTimeout:             options.IdleTimeout.Build(),
			KeepAlivePeriod:         options.KeepAlivePeriod.Build(),
			StreamReceiveWindow:     options.StreamReceiveWindow.Value(),
			ConnectionReceiveWindow: options.ConnectionReceiveWindow.Value(),
			MaxConcurrentStreams:    options.MaxConcurrentStreams,
			InitialPacketSize:       options.InitialPacketSize,
			DisablePathMTUDiscovery: options.DisablePathMTUDiscovery,
		},
		UUID:              userUUID,
		Password:          options.Password,
		CongestionControl: options.CongestionControl,
		Underlay:          options.Underlay,
	})
	if err != nil {
		return nil, err
	}
	return &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeJuicity, tag, options.Network.Build(), options.DialerOptions),
		logger:  logger,
		client:  client,
	}, nil
}

// DecodeCertChainHash reads pinned_certchain_sha256 in any form the reference client takes:
// hex, or base64 in the URL-safe or the standard alphabet, padded or not.
func DecodeCertChainHash(value string) ([]byte, error) {
	value = strings.TrimSpace(value)
	for _, decode := range []func(string) ([]byte, error){
		hex.DecodeString,
		base64.URLEncoding.DecodeString,
		base64.StdEncoding.DecodeString,
		base64.RawURLEncoding.DecodeString,
		base64.RawStdEncoding.DecodeString,
	} {
		hash, err := decode(value)
		if err == nil && len(hash) == 32 {
			return hash, nil
		}
	}
	return nil, E.New("invalid pinned_certchain_sha256: expected a SHA-256 hash in base64 or hex")
}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	switch N.NetworkName(network) {
	case N.NetworkTCP:
		h.logger.InfoContext(ctx, "outbound connection to ", destination)
		return h.client.DialConn(ctx, destination)
	case N.NetworkUDP:
		conn, err := h.ListenPacket(ctx, destination)
		if err != nil {
			return nil, err
		}
		return bufio.NewBindPacketConn(conn, destination), nil
	default:
		return nil, E.New("unsupported network: ", network)
	}
}

func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	h.logger.InfoContext(ctx, "outbound packet connection to ", destination)
	return h.client.ListenPacket(ctx, destination)
}

func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	_ = h.client.CloseWithError(E.New("network changed"))
}

func (h *Outbound) MultiplexEnabled() bool {
	return true
}

func (h *Outbound) SetKeepIdleConnections(keep bool) {
	h.client.SetKeepIdleConnections(keep)
}

func (h *Outbound) CloseIdleConnections() {
	h.client.CloseIdleConnections()
}

func (h *Outbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateInitialize {
		return nil
	}
	scope.Add(func() error {
		return h.client.CloseWithError(os.ErrClosed)
	})
	return nil
}
