package balancer

import (
	"context"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic" //H
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/monitoring"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
)

func RegisterLoadBalance(registry *outbound.Registry) {
	outbound.Register[option.BalancerOutboundOptions](registry, C.TypeBalancer, NewLoadBalance)
}

var _ adapter.OutboundGroup = (*Balancer)(nil)

const (
	StrategyRoundRobin        = "round-robin"
	StrategyConsistentHashing = "consistent-hashing"
	StrategyStickySessions    = "sticky-sessions"
	StrategyLowestDelay       = "lowest-delay"
)

type Balancer struct {
	outbound.Adapter
	ctx                          context.Context
	router                       adapter.Router
	outbound                     adapter.OutboundManager
	connection                   adapter.ConnectionManager
	logger                       log.ContextLogger
	tags                         []string
	link                         string
	interval                     time.Duration
	tolerance                    uint16
	idleTimeout                  time.Duration
	strategyFn                   Strategy
	options                      option.BalancerOutboundOptions
	interruptExternalConnections bool

	monitor *monitoring.OutboundMonitoring

	availbleOutbounds []adapter.Outbound
	close             chan struct{}
	closeOnce         sync.Once
	interruptGroup    *interrupt.Group
	members           map[string]*interrupt.Group   // the connections of each member
	dead              map[string]bool               // the members whose last test failed
	results           atomic.Pointer[memberResults] //H: of the last update, for failoverMember
	aside             setAside                      //H: the members that failed where others did not
}

func NewLoadBalance(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.BalancerOutboundOptions) (adapter.Outbound, error) {
	outbound := &Balancer{
		Adapter:                      outbound.NewAdapter(C.TypeBalancer, tag, []string{N.NetworkTCP, N.NetworkUDP}, options.Outbounds),
		ctx:                          ctx,
		router:                       router,
		outbound:                     service.FromContext[adapter.OutboundManager](ctx),
		connection:                   service.FromContext[adapter.ConnectionManager](ctx),
		logger:                       logger,
		tags:                         options.Outbounds,
		tolerance:                    options.Tolerance,
		interruptExternalConnections: options.InterruptExistConnections,
		options:                      options,
		interruptGroup:               interrupt.NewGroup(),
		close:                        make(chan struct{}),
		aside:                        newSetAside(), //H
	}
	if len(outbound.tags) == 0 {
		return nil, E.New("missing tags")
	}

	return outbound, nil
}

var _ adapter.PerConnectionOutboundGroup = (*Balancer)(nil)

func (s *Balancer) SelectsPerConnection() {}

func (s *Balancer) Strategy() string {
	return s.options.Strategy
}

func (s *Balancer) Start() error {
	s.monitor = monitoring.Get(s.ctx)
	s.logger.Info("starting load balance, monitoring enabled: ", s.monitor != nil)
	outbounds := make([]adapter.Outbound, 0, len(s.tags))
	for i, tag := range s.tags {
		detour, loaded := s.outbound.Outbound(tag)
		if !loaded {
			return E.New("outbound ", i, " not found: ", tag)
		}
		outbounds = append(outbounds, detour)
	}
	s.availbleOutbounds = outbounds
	s.members = make(map[string]*interrupt.Group, len(outbounds))
	s.dead = make(map[string]bool, len(outbounds))
	for _, detour := range outbounds {
		s.members[detour.Tag()] = interrupt.NewGroup()
	}
	if s.options.Strategy == "" {
		s.options.Strategy = StrategyRoundRobin
	}
	switch s.options.Strategy {
	case StrategyRoundRobin:
		s.strategyFn = NewRoundRobin(outbounds, s.options)
	case StrategyConsistentHashing:
		s.strategyFn = NewConsistentHashing(outbounds, s.options)
	case StrategyStickySessions:
		sticky, err := NewStickySession(outbounds, s.options) //H
		if err != nil {                                       //H
			return err //H
		} //H
		s.strategyFn = sticky //H
	case StrategyLowestDelay:
		s.strategyFn = NewLowestDelay(outbounds, s.options)
	case StrategyPool: //H
		pool, err := NewPool(outbounds, s.options) //H
		if err != nil {                            //H
			return err //H
		} //H
		s.strategyFn = pool //H
	default:
		return E.New("unknown load balance strategy: ", s.options.Strategy)
	}
	if s.monitor != nil {
		history := scored(s.monitor.OutboundsHistory(s.Tag()), s.options.JitterWeight, s.options.TransferWeight) //H: jitter, transfer check
		s.results.Store(&memberResults{history, history})                                                        //H
		s.strategyFn.UpdateOutboundsInfo(history)                                                                //H: the cached results choose the first member
	}
	if lowest, ok := s.strategyFn.(*LowestDelay); ok { //H: the LOWEST log, from here on: the first choice is logged as the start
		lowest.logger, lowest.tag = s.logger, s.Tag() //H
		s.logger.Info("LOWEST ", s.Tag(), ": starts on ", lowest.Now())
	} //H

	return nil
}

func (s *Balancer) PostStart() error {
	go s.worker()

	return nil
}

func (s *Balancer) worker() {
	observer, err := s.monitor.SubscribeGroup(s.Tag())
	if err != nil {
		s.logger.Error("failed to observe monitoring group: ", err)
		return
	}
	defer s.monitor.UnsubscribeGroup(s.Tag(), observer)

	for {
		var back <-chan time.Time                    //H: when a member set aside is valid again
		if _, after := s.membersAside(); after > 0 { //H
			back = time.After(after) //H
		} //H
		select {
		case <-s.close:
			return
		case <-s.aside.changed: //H
			s.update(s.monitor.OutboundsHistory(s.Tag())) //H
		case <-back: //H
			s.update(s.monitor.OutboundsHistory(s.Tag())) //H
		case <-s.stayOver(): //H: the best known takes the selection
			s.update(s.monitor.OutboundsHistory(s.Tag())) //H

		case <-s.ctx.Done():
			return
		case _, ok := <-observer:
			if !ok {
				return
			}
			s.update(s.monitor.OutboundsHistory(s.Tag()))
		}
	}
}
func (s *Balancer) Close() error {
	s.closeOnce.Do(func() { close(s.close) })
	return nil
}

func (s *Balancer) Now() string {
	if s.strategyFn == nil {
		return ""
	}
	return s.strategyFn.Now()
}

func (s *Balancer) All() []string {
	return s.tags
}

func (s *Balancer) Selected(network string) adapter.Outbound {
	tag := s.Now()
	if tag == "" {
		return nil
	}
	outbound, _ := s.outbound.Outbound(tag)
	return outbound
}

// AttachConnection tracks a connection of the route that cannot be attributed to a member; the
// member's own connection under it is tracked by its group, and closing that closes this one.
func (s *Balancer) AttachConnection(closer io.Closer) func() {
	return s.interruptGroup.Add(closer, true)
}

func (s *Balancer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil {
		metadata = &adapter.InboundContext{}
	}
	outbound := s.strategyFn.Select(*metadata, network, true)
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	if metadata != nil {
		metadata.SetRealOutbound(outbound.Tag())
	}

	if s.failsOver(outbound, network) { //H
		conn, _, _, err := s.dialWithFailover(ctx, network, destination, outbound, s.failoverMembers()) //H
		if err != nil {                                                                                 //H
			s.logDialError(ctx, err) //H
			return nil, err          //H
		} //H
		return conn, nil //H
	} //H
	conn, err := outbound.DialContext(ctx, network, destination)
	if err == nil {
		return s.memberGroup(outbound.Tag()).NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	s.logDialError(ctx, err)          //H: a canceled one is no error ...
	s.dialFailed(ctx, outbound.Tag()) //H: ... and has nothing tested

	return nil, err
}

func (s *Balancer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	metadata := adapter.ContextFrom(ctx)
	if metadata == nil {
		metadata = &adapter.InboundContext{}
	}
	outbound := s.strategyFn.Select(*metadata, N.NetworkUDP, true)
	if outbound == nil {
		return nil, E.New("missing supported outbound")
	}
	if metadata != nil {
		metadata.SetRealOutbound(outbound.Tag())
	}

	if s.failsOver(outbound, N.NetworkUDP) { //H
		conn, _, _, err := s.listenWithFailover(ctx, destination, outbound, s.failoverMembers()) //H
		if err != nil {                                                                          //H
			s.logDialError(ctx, err) //H
			return nil, err          //H
		} //H
		return conn, nil //H
	} //H
	conn, err := outbound.ListenPacket(ctx, destination)
	if err == nil {
		return s.memberGroup(outbound.Tag()).NewPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx)), nil
	}
	s.logDialError(ctx, err)          //H: a canceled one is no error ...
	s.dialFailed(ctx, outbound.Tag()) //H: ... and has nothing tested
	return nil, err
}

func (s *Balancer) NewConnection(ctx context.Context, conn net.Conn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	selected := s.strategyFn.Select(metadata, metadata.Network, true)
	if selected == nil {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("missing supported outbound"))
		return
	}
	chosen := selected                           //H
	selected = s.siteMember(selected, &metadata) //H: not the one the site fails through
	metadata.SetRealOutbound(selected.Tag())
	outboundHandler, isHandler := selected.(adapter.ConnectionHandler) //H
	if !isHandler && s.failsOver(selected, metadata.Network) {         //H: tracked under the member that opens it
		s.connection.NewConnection(ctx, s.newFailoverOutbound(chosen, selected, &metadata), conn, metadata, onClose) //H
		return                                                                                                       //H
	} //H
	conn = s.memberGroup(selected.Tag()).NewConn(conn, interrupt.IsExternalConnectionFromContext(ctx))
	if isHandler { //H
		outboundHandler.NewConnection(ctx, conn, metadata, onClose)
	} else {
		s.connection.NewConnection(ctx, selected, conn, metadata, onClose)
	}
}

func (s *Balancer) NewPacketConnection(ctx context.Context, conn N.PacketConn, metadata adapter.InboundContext, onClose N.CloseHandlerFunc) {
	ctx = interrupt.ContextWithIsExternalConnection(ctx, true)
	selected := s.strategyFn.Select(metadata, metadata.Network, true)
	if selected == nil {
		N.CloseOnHandshakeFailure(conn, onClose, E.New("missing supported outbound"))
		return
	}
	chosen := selected                           //H
	selected = s.siteMember(selected, &metadata) //H: not the one the site fails through
	metadata.SetRealOutbound(selected.Tag())
	outboundHandler, isHandler := selected.(adapter.PacketConnectionHandler) //H
	if !isHandler && s.failsOver(selected, metadata.Network) {               //H: tracked under the member that opens it
		s.connection.NewPacketConnection(ctx, s.newFailoverOutbound(chosen, selected, &metadata), conn, metadata, onClose) //H
		return                                                                                                             //H
	} //H
	conn = s.memberGroup(selected.Tag()).NewSingPacketConn(conn, interrupt.IsExternalConnectionFromContext(ctx))
	if isHandler { //H
		outboundHandler.NewPacketConnection(ctx, conn, metadata, onClose)
	} else {
		s.connection.NewPacketConnection(ctx, selected, conn, metadata, onClose)
	}
}

func (s *Balancer) PreMatchFlow(network string, destination netip.Addr) adapter.PreMatchAction {
	selected := s.strategyFn.Select(adapter.InboundContext{Network: network}, network, false)
	if selected == nil {
		return adapter.PreMatchReject
	}
	if flowOutbound, isFlowOutbound := selected.(adapter.FlowOutbound); isFlowOutbound {
		return flowOutbound.PreMatchFlow(network, destination)
	}
	return adapter.PreMatchContinue
}
