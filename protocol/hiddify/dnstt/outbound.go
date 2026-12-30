package dnstt

import (
	"context"
	"fmt"
	"github.com/sagernet/sing-box/common/dialer"
	"net"
	"sync"
	"time"

	dnstt "github.com/net2share/vaydns/client"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/common/dnspool"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json/badoption"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/uot"
	"github.com/sagernet/sing/service"
)

func RegisterOutbound(registry *outbound.Registry) {
	outbound.Register[option.DnsttOptions](registry, C.TypeDNSTT, NewOutbound)
}

var (
	_ adapter.Outbound                = (*Outbound)(nil)
	_ adapter.InterfaceUpdateListener = (*Outbound)(nil)
)

type Outbound struct {
	outbound.Adapter
	dnsRouter adapter.DNSRouter
	logger    logger.ContextLogger
	ctx       context.Context // canceled by Close, which ends the resolver tests
	cancel    context.CancelFunc

	candidateResolvers []dnspool.Candidate
	testSlots          chan struct{} // the tunnels made for a test at once
	dialerControl      control.Func  // of the resolver sockets VayDNS opens itself
	resolvers          []dnstt.Resolver
	tunnels            []*tunnelSlot // single_resolver: one for each resolver, made at its first use
	shared             tunnelSlot    // the tunnel over all the resolvers
	live               map[*sharedTunnel]struct{}
	newTunnel          func(resolvers []dnstt.Resolver) (dnsTunnel, error)
	mu                 sync.Mutex // the resolvers and tunnels; never held while one connects, see h_tunnel.go
	cache              adapter.CacheFile
	uotClient          *uot.Client
	ready              readyState
	resolve            bool
	tunnel_index       int

	pool *dnspool.Pool // the outbound's own resolver pool, set when options.SmartPool is enabled

	options option.DnsttOptions
}

func (c *Outbound) PreStart() error {
	c.cache = service.FromContext[adapter.CacheFile](c.ctx)
	return nil
}

func (h *Outbound) PostStart() error {
	if h.pool != nil {
		go h.fillPool()
		return nil
	}
	go h.testResolvers()
	return nil
}

func initDuration(d *badoption.Duration, defultDuration time.Duration) time.Duration {
	b := d.Build()
	if b <= 0 {
		return defultDuration
	}
	return b
}

func NewOutbound(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options option.DnsttOptions) (adapter.Outbound, error) {

	// if options.TunnelPerResolver <= 0 {
	// 	options.TunnelPerResolver = 4
	// }

	resolvers, err := getConfigResolvers(options)
	if err != nil {
		return nil, err
	}

	if len(resolvers) == 0 {
		return nil, E.New("at least one resolver is required")
	}
	// the resolver sockets are opened by the DNSTT client, not through a sing-box dialer: give
	// them the socket control of one (bind_interface, routing_mark, the platform's protect), or
	// on a VPN their queries loop back into the tunnel
	defaultDialer, err := dialer.NewDefault(ctx, options.DialerOptions)
	if err != nil {
		return nil, err
	}
	if options.Detour.Tag != "" {
		logger.Warn("dnstt: detour is not supported, the DNS queries go out directly")
	}
	if options.RecordType == "" {
		options.RecordType = "txt"
	}
	if options.PublicKey == "" {
		return nil, E.New("public key is required")
	}

	if options.Domain == "" {
		return nil, E.New("domain is required")
	}
	// a setting that can never work, such as a key that cannot be read, fails the outbound here,
	// with the reason, instead of every connection
	tunnel, err := newTunnel(options, poolResolver(options, "127.0.0.1:53"))
	if err != nil {
		return nil, err
	}
	if err = tunnel.Check(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	out := &Outbound{
		Adapter: outbound.NewAdapterWithDialerOptions(C.TypeDNSTT, tag, []string{N.NetworkTCP}, options.DialerOptions),
		ctx:     ctx,
		cancel:  cancel,
		logger:  logger,

		candidateResolvers: resolvers,
		testSlots:          make(chan struct{}, maxTestTunnels),
		dialerControl:      defaultDialer.UDPListenerControl(),
		resolvers:          make([]dnstt.Resolver, 0),
		tunnels:            make([]*tunnelSlot, 0),
		live:               make(map[*sharedTunnel]struct{}),

		options: options,
	}
	out.newTunnel = func(resolvers []dnstt.Resolver) (dnsTunnel, error) {
		tunnel, err := out.createDnsttTunnel(resolvers)
		if err != nil {
			return nil, err // not a nil *Tunnel in the interface
		}
		return tunnel, nil
	}

	if usePool(options, resolvers) {
		poolOptions := poolOptions(options)
		dial, err := dnspool.DialFunc(ctx, options.DialerOptions, poolOptions.QueriesPerSocket)
		if err != nil {
			return nil, err
		}
		// DNSTT's KCP times its retransmissions by the round trip and loses more from a query
		// held for capacity than from one failed at once: measured on one resolver limited to 30
		// queries a second, 82 kbps held against 173 failing fast
		poolOptions.FailFast = true
		pool, err := dnspool.StartPool(logger, tag, poolOptions, dial)
		if err != nil {
			cancel()
			return nil, err
		}
		out.pool = pool
		out.resolvers = []dnstt.Resolver{poolResolver(options, pool.Addr())}
		out.tunnels = []*tunnelSlot{nil}
		logger.InfoContext(ctx, "dnstt smart_pool listening on ", pool.Addr())
	}

	return out, nil

}

func (h *Outbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if err := h.waitReady(ctx); err != nil {
		return nil, err
	}
	if h.options.SingleResolver {
		return h.OpenStreamSingleResolver(ctx)
	}
	return h.OpenStream(ctx)
}
func (h *Outbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	if err := h.waitReady(ctx); err != nil {
		return nil, err
	}
	ctx, metadata := adapter.ExtendContext(ctx)
	metadata.Outbound = h.Tag()
	metadata.Destination = destination
	if h.uotClient != nil {
		h.logger.InfoContext(ctx, "outbound UoT packet connection to ", destination)
		return h.uotClient.ListenPacket(ctx, destination)
	}
	return nil, E.New("UoT is not enabled for this outbound")
}

// InterfaceUpdated has the pool test the resolvers that failed again, on the new network.
func (h *Outbound) InterfaceUpdated(ctx context.Context) {
	h.pool.NetworkChanged()
}

func (c *Outbound) isReady() bool {
	state, _ := c.ready.get()
	return state == stateReady
}

// Status is failed once every resolver failed its test. //H
func (c *Outbound) Status() adapter.Status {
	switch state, _ := c.ready.get(); state {
	case stateReady:
		return adapter.StatusReady
	case stateFailed:
		return adapter.StatusFailed
	}
	return adapter.StatusConnecting
}

// StatusError is why it failed: no resolver passed its test. //H
func (c *Outbound) StatusError() error {
	if state, _ := c.ready.get(); state == stateFailed {
		return E.New("none of the ", len(c.candidateResolvers), " resolvers passed the test")
	}
	return nil
}

func (w *Outbound) DisplayType() string {
	str := C.ProxyDisplayName(w.Type()) // the status is shown on its own
	if w.isReady() {
		str += fmt.Sprint(" · ", w.resolversInUse(), " resolvers")
	}
	return str
}

func (c *Outbound) Close() error {
	c.cancel()
	c.closeTunnels()
	if c.pool != nil {
		_ = c.pool.Close()
	}
	return nil
}
