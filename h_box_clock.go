package box

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/hiddify/clock"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

// backgroundClock is the NTP client of `ntp.background`: the box starts without waiting for it.
// What needs the time reads it at every handshake, so a correction needs no reload: only the
// tests that failed with the old time are run again.
type backgroundClock struct {
	*clock.Service
	ctx context.Context
}

var _ adapter.LifecycleService = (*backgroundClock)(nil)

func newBackgroundClock(ctx context.Context, logger log.ContextLogger, options option.NTPOptions, monitor *monitoring.OutboundMonitoring) (*backgroundClock, error) {
	if options.WriteToSystem {
		return nil, E.New("ntp: write_to_system does not work with background")
	}
	first := options.ServerOptions.Build()
	if !first.IsValid() {
		first = M.ParseSocksaddr("time.apple.com")
	}
	servers := []M.Socksaddr{first}
	for _, server := range options.FallbackServers {
		servers = append(servers, M.ParseSocksaddr(server))
	}
	isDomain := false
	for i := range servers {
		if !servers[i].IsValid() {
			return nil, E.New("ntp: invalid server: ", options.FallbackServers[i-1])
		}
		if servers[i].Port == 0 {
			servers[i].Port = 123
		}
		isDomain = isDomain || servers[i].IsDomain()
	}
	ntpDialer, err := dialer.New(ctx, options.DialerOptions, isDomain)
	if err != nil {
		return nil, E.Cause(err, "create NTP service")
	}
	return &backgroundClock{ctx: ctx, Service: clock.New(clock.Options{
		Dialer: ntpDialer, Logger: logger, Servers: servers,
		Interval: time.Duration(options.Interval), OnChange: monitor.ClockChanged,
	})}, nil
}

func (c *backgroundClock) Name() string { return "clock" }

func (c *backgroundClock) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	switch stage {
	case adapter.StartStateInitialize: // the cache file is open, nothing has connected yet
		if cache := service.FromContext[adapter.CacheFile](c.ctx); cache != nil {
			c.Load(cache)
		}
	case adapter.StartStatePostStart: // the DNS servers run
		ctx, cancel := context.WithCancel(c.ctx)
		scope.Add(func() error { cancel(); return nil })
		go c.Run(ctx, service.FromContext[pause.Manager](c.ctx))
	}
	return nil
}
