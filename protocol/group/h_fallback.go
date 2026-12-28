package group

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

// The fallback group dials its outbounds in order and uses the first that connects. An outbound
// that fails is skipped for blacklist_timeout (one minute by default), and tried only after the
// others fail, so a dead outbound costs one failed dial per timeout, not one per connection. TCP and
// UDP are apart: many outbounds carry only TCP, and their failed UDP says nothing about it.
// It sees dial failures only: an outbound that connects lazily (early data) and fails later is
// not caught; a URL test group suits those better. Ported from shtorm-7/sing-box-extended.

const defaultBlacklistTimeout = time.Minute

func RegisterFallback(registry *outbound.Registry) {
	outbound.Register[option.FallbackOutboundOptions](registry, C.TypeFallback, NewFallback)
}

var (
	_ adapter.OutboundGroup              = (*Fallback)(nil)
	_ adapter.PerConnectionOutboundGroup = (*Fallback)(nil)
)

// fallbackPath is a member with the network it is used for.
type fallbackPath struct{ tag, network string }

type Fallback struct {
	outbound.Adapter
	outbound         adapter.OutboundManager
	logger           logger.ContextLogger
	tags             []string
	outbounds        map[string]adapter.Outbound
	blacklistTimeout time.Duration

	access    sync.Mutex
	lastUsed  map[string]string // by network
	blacklist map[fallbackPath]time.Time
}

func NewFallback(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.FallbackOutboundOptions) (adapter.Outbound, error) {
	if len(options.Outbounds) == 0 {
		return nil, E.New("missing tags")
	}
	blacklistTimeout := time.Duration(options.BlacklistTimeout)
	if blacklistTimeout <= 0 {
		blacklistTimeout = defaultBlacklistTimeout
	}
	return &Fallback{
		Adapter:          outbound.NewAdapter(C.TypeFallback, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		outbound:         service.FromContext[adapter.OutboundManager](ctx),
		logger:           logger,
		tags:             options.Outbounds,
		outbounds:        make(map[string]adapter.Outbound, len(options.Outbounds)),
		blacklistTimeout: blacklistTimeout,
		lastUsed:         map[string]string{N.NetworkTCP: options.Outbounds[0], N.NetworkUDP: options.Outbounds[0]},
		blacklist:        make(map[fallbackPath]time.Time),
	}, nil
}

func (s *Fallback) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStateStart {
		return nil
	}
	for i, tag := range s.tags {
		detour, loaded := s.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		s.outbounds[tag] = detour
	}
	return nil
}

func (s *Fallback) SelectsPerConnection() {}

func (s *Fallback) Now() string {
	return s.now(N.NetworkTCP)
}

func (s *Fallback) now(network string) string {
	s.access.Lock()
	defer s.access.Unlock()
	return s.lastUsed[network]
}

func (s *Fallback) All() []string {
	return s.tags
}

// References keeps every member in use: any of them may carry the next connection.
func (s *Fallback) References() ([]string, []string) {
	return s.tags, nil
}

func (s *Fallback) Selected(network string) adapter.Outbound {
	if N.NetworkName(network) != N.NetworkUDP {
		network = N.NetworkTCP
	}
	return s.outbounds[s.now(N.NetworkName(network))]
}

func (s *Fallback) AttachConnection(closer io.Closer) func() {
	return func() {}
}

// order returns the members to try for network: those not blacklisted in order, then the blacklisted ones.
func (s *Fallback) order(network string) []string {
	s.access.Lock()
	defer s.access.Unlock()
	now := time.Now()
	active := make([]string, 0, len(s.tags))
	var blacklisted []string
	for _, tag := range s.tags {
		if !common.Contains(s.outbounds[tag].Network(), network) {
			continue
		}
		path := fallbackPath{tag, network}
		if expiry, loaded := s.blacklist[path]; loaded {
			if now.Before(expiry) {
				blacklisted = append(blacklisted, tag)
				continue
			}
			delete(s.blacklist, path)
		}
		active = append(active, tag)
	}
	return append(active, blacklisted...)
}

func (s *Fallback) succeeded(tag string, network string) {
	s.access.Lock()
	delete(s.blacklist, fallbackPath{tag, network})
	s.lastUsed[network] = tag
	s.access.Unlock()
}

func (s *Fallback) failed(ctx context.Context, tag string, network string, err error) {
	s.logger.InfoContext(ctx, "fallback: ", tag, ": ", err)
	s.access.Lock()
	path := fallbackPath{tag, network}
	if _, loaded := s.blacklist[path]; !loaded {
		s.blacklist[path] = time.Now().Add(s.blacklistTimeout)
	}
	s.access.Unlock()
}

func (s *Fallback) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	networkName := N.NetworkName(network)
	order := s.order(networkName)
	if len(order) == 0 {
		return nil, E.New("no outbound supports ", network)
	}
	var errs []error
	for _, tag := range order {
		conn, err := s.outbounds[tag].DialContext(ctx, network, destination)
		if err == nil {
			s.succeeded(tag, networkName)
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		s.failed(ctx, tag, networkName, err)
		errs = append(errs, E.Cause(err, tag))
	}
	return nil, E.Errors(errs...)
}

func (s *Fallback) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	order := s.order(N.NetworkUDP)
	if len(order) == 0 {
		return nil, E.New("no outbound supports UDP")
	}
	var errs []error
	for _, tag := range order {
		conn, err := s.outbounds[tag].ListenPacket(ctx, destination)
		if err == nil {
			s.succeeded(tag, N.NetworkUDP)
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		s.failed(ctx, tag, N.NetworkUDP, err)
		errs = append(errs, E.Cause(err, tag))
	}
	return nil, E.Errors(errs...)
}
