package dhcpserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	boxService "github.com/sagernet/sing-box/adapter/service"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/insomniacslk/dhcp/dhcpv4"
)

const retryInterval = 15 * time.Second

func RegisterService(registry *boxService.Registry) {
	boxService.Register[option.DHCPServerServiceOptions](registry, C.TypeDHCPServer, NewService)
}

type Service struct {
	boxService.Adapter
	ctx           context.Context
	logger        log.ContextLogger
	interfaceName string
	address       netip.Prefix
	handler       *handler
}

func NewService(ctx context.Context, logger log.ContextLogger, tag string, options option.DHCPServerServiceOptions) (adapter.Service, error) {
	if !supported {
		return nil, E.New("the DHCP server works only on Linux")
	}
	if options.Interface == "" {
		return nil, E.New("missing interface")
	}
	pool, err := newPool(options)
	if err != nil {
		return nil, err
	}
	leaseTime := time.Duration(options.LeaseTime)
	if leaseTime == 0 {
		leaseTime = defaultLeaseTime
	} else if leaseTime < minLeaseTime {
		return nil, E.New("lease_time ", leaseTime, " is shorter than ", minLeaseTime)
	}
	servers := []net.IP{options.Address.Addr().AsSlice()}
	if len(options.DNS) > 0 {
		servers = nil
	}
	for _, server := range options.DNS {
		if !server.Is4() {
			return nil, E.New("DNS server ", server, " is not an IPv4 address")
		}
		servers = append(servers, server.AsSlice())
	}
	return &Service{
		Adapter:       boxService.NewAdapter(C.TypeDHCPServer, tag),
		ctx:           ctx,
		logger:        logger,
		interfaceName: options.Interface,
		address:       options.Address,
		handler: &handler{
			logger:    logger,
			pool:      pool,
			mask:      net.CIDRMask(options.Address.Bits(), 32),
			dns:       servers,
			leaseTime: leaseTime,
		},
	}, nil
}

func (s *Service) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	if stage != adapter.StartStatePostStart {
		return nil
	}
	ctx, cancel := context.WithCancel(s.ctx)
	var group sync.WaitGroup
	scope.Add(func() error {
		cancel()
		group.Wait()
		return nil
	})
	group.Go(func() { s.loop(ctx) })
	return nil
}

// loop serves until the service is closed. What stops it, a cable that is out or another DHCP server,
// must not stop the connection, and may be gone later.
func (s *Service) loop(ctx context.Context) {
	var lastError string
	for ctx.Err() == nil {
		err := s.serve(ctx)
		if ctx.Err() != nil {
			return
		}
		if message := err.Error(); message != lastError {
			s.logger.Error(E.Cause(err, "DHCP server on ", s.interfaceName))
			lastError = message
		}
		select {
		case <-ctx.Done():
		case <-time.After(retryInterval):
		}
	}
}

func (s *Service) serve(ctx context.Context) error {
	restore, err := prepareInterface(s.interfaceName, s.address)
	if err != nil {
		return err
	}
	defer restore()
	// two servers in one network hand out addresses and gateways against each other
	other, err := findServer(ctx, s.interfaceName)
	if err != nil {
		s.logger.Debug(E.Cause(err, "look for another DHCP server"))
	} else if other.IsValid() && other != s.address.Addr() {
		return E.New("another DHCP server, ", other, ", is in this network already: turn it off first")
	}
	conn, err := listen(ctx, s.ctx, s.interfaceName, dhcpv4.ServerPort)
	if err != nil {
		return E.Cause(err, "another DHCP server on this device may use the port")
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	s.logger.Info("DHCP server started on ", s.interfaceName, ": ", s.handler.pool.size, " addresses from ", s.handler.pool.start)
	buffer := make([]byte, 4096)
	for {
		n, _, err := conn.ReadFrom(buffer)
		if err != nil {
			return err
		}
		request, err := dhcpv4.FromBytes(buffer[:n])
		if err != nil {
			continue
		}
		reply, err := s.handler.handle(request, time.Now())
		if err != nil {
			s.logger.Warn(err)
		}
		if reply == nil {
			continue
		}
		_, err = conn.WriteTo(reply.ToBytes(), destinationOf(request, reply))
		if err != nil && !errors.Is(err, net.ErrClosed) {
			s.logger.Warn(E.Cause(err, "answer ", request.ClientHWAddr))
		}
	}
}
