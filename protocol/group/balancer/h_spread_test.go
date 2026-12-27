package balancer

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// newMonitoredBalancer is a started balancer with the monitoring its members' results come from;
// the monitoring runs no test.
func newMonitoredBalancer(t *testing.T, options option.BalancerOutboundOptions, members ...*fakeOutbound) (*Balancer, *monitoring.OutboundMonitoring, context.Context) {
	t.Helper()
	ctx, manager := newBalancerCtx(t, outs(members...)...)
	logger := log.NewNOPFactory().NewLogger("test")
	monitor, err := monitoring.NewOutboundMonitoring(ctx, logger, option.MonitoringOptions{RetestGap: badoption.Duration(time.Millisecond)})
	require.NoError(t, err)
	service.MustRegisterPtr(ctx, monitor)
	t.Cleanup(func() { monitor.Close() })
	history := make(map[string]*adapter.URLTestHistory)
	for i, member := range members {
		options.Outbounds = append(options.Outbounds, member.tag)
		history[member.tag] = his(uint16(50 + i))
	}
	out, err := NewLoadBalance(ctx, nil, logger, "lb", options)
	require.NoError(t, err)
	lb := out.(*Balancer)
	manager.list = append(manager.list, lb)
	require.NoError(t, htest.Start(monitor, adapter.StartStateInitialize))
	require.NoError(t, lb.Start())
	lb.update(history)
	return lb, monitor, ctx
}

// A group that spreads its connections carries IPv6 only when every member it uses does. It was
// judged by the one member it names as its current one (hiddify-app #3052): with IPv6 there and
// not at the others, the apps got IPv6 addresses, and every site that went to another member
// waited for a failed connection first.
func TestH_SpreadingGroupIPv6(t *testing.T) {
	for _, strategy := range []string{StrategyPool, StrategyRoundRobin, StrategyConsistentHashing, StrategyStickySessions} {
		t.Run(strategy, func(t *testing.T) {
			a, b, c := newFake("a"), newFake("b"), newFake("c")
			lb, monitor, _ := newMonitoredBalancer(t, option.BalancerOutboundOptions{Strategy: strategy, Pool: 2}, a, b, c)
			monitor.ObserveIPv6("a", true)
			_, known := monitor.OutboundIPv6("lb")
			require.False(t, known, "nothing is known of b")
			monitor.ObserveIPv6("b", false)
			monitor.ObserveIPv6("b", false)
			supported, known := monitor.OutboundIPv6("lb")
			require.True(t, known)
			require.False(t, supported, "b carries connections of the group, without IPv6")

			// a member that gets no connection of the group says nothing
			if strategy == StrategyPool {
				require.ElementsMatch(t, []string{"a", "b"}, lb.SpreadsOver())
				monitor.ObserveIPv6("b", true)
				supported, known = monitor.OutboundIPv6("lb")
				require.True(t, known && supported, "c, outside the pool, is not known")
			}
		})
	}
	t.Run(StrategyLowestDelay, func(t *testing.T) {
		a, b := newFake("a"), newFake("b")
		lb, monitor, _ := newMonitoredBalancer(t, option.BalancerOutboundOptions{Strategy: StrategyLowestDelay}, a, b)
		require.Empty(t, lb.SpreadsOver())
		monitor.ObserveIPv6("a", true)
		supported, known := monitor.OutboundIPv6("lb")
		require.True(t, known && supported, "every connection goes through a")
	})
}

// A site that failed through its member goes through another one, and comes back when that is no
// better; every other site keeps its member.
func TestH_BalancerSiteFailures(t *testing.T) {
	a, b, c, d := newFake("a"), newFake("b"), newFake("c"), newFake("d")
	options := option.BalancerOutboundOptions{Strategy: StrategyLowestDelay, SiteFailures: 1}
	lb, monitor, _ := newMonitoredBalancer(t, options, a, b, c, d)
	site := &adapter.InboundContext{Network: N.NetworkTCP, Domain: "blocked.example"}
	other := &adapter.InboundContext{Network: N.NetworkTCP, Domain: "open.example"}
	refused := errors.New("EOF")

	require.Equal(t, a, lb.siteMember(a, site))
	monitor.ObserveDial("a", "blocked.example", context.Canceled)
	require.Equal(t, a, lb.siteMember(a, site), "the app gave it up")
	monitor.ObserveDial("a", "blocked.example", refused)
	require.Equal(t, b, lb.siteMember(a, site))
	require.Equal(t, a, lb.siteMember(a, other))
	monitor.ObserveDial("a", "blocked.example", nil)
	require.Equal(t, a, lb.siteMember(a, site), "it answered after all")

	for _, tag := range []string{"a", "b"} {
		monitor.ObserveDial(tag, "blocked.example", refused)
	}
	require.Equal(t, c, lb.siteMember(a, site))
	monitor.ObserveDial("c", "blocked.example", refused)
	require.Equal(t, a, lb.siteMember(a, site), "down everywhere: it stays with its member")

	lb.options.SiteFailures = 0
	monitor.ObserveDial("c", "blocked.example", nil)
	require.Equal(t, a, lb.siteMember(a, site), "off")
}

// The whole way: the app's tries to a site its server closes unanswered end at the server that
// carries it. The pool sends the site to the same member every time.
func TestH_BalancerSiteFailuresRouted(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	closes := func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		near, far := net.Pipe()
		go func() {
			_, _ = far.Read(make([]byte, 16))
			time.Sleep(20 * time.Millisecond) // as a server is some time away
			far.Close()
		}()
		return near, nil
	}
	lb, monitor, ctx := newMonitoredBalancer(t, option.BalancerOutboundOptions{Strategy: StrategyPool, Pool: 2, SiteFailures: 1}, a, b)
	metadata := adapter.InboundContext{Network: N.NetworkTCP, Domain: "blocked.example", Destination: testDestination}
	own, next := a, b
	if lb.strategyFn.Select(metadata, N.NetworkTCP, false) == adapter.Outbound(b) {
		own, next = b, a
	}
	own.dial, next.dial = closes, echo("ok", 0)
	service.MustRegister[adapter.DialObserver](ctx, monitor)
	manager := route.NewConnectionManager(ctx, log.NewNOPFactory().NewLogger("connection"))
	require.NoError(t, htest.Start(manager, adapter.StartStateInitialize))
	lb.connection = manager
	try := func() (string, error) {
		app, inbound := net.Pipe()
		defer app.Close()
		lb.NewConnection(ctx, inbound, metadata, func(error) {})
		require.NoError(t, app.SetDeadline(time.Now().Add(5*time.Second)))
		if _, err := app.Write([]byte("hello")); err != nil {
			return "", err
		}
		answer := make([]byte, 2)
		_, err := io.ReadFull(app, answer)
		return string(answer), err
	}
	_, err := try()
	require.Error(t, err)
	answer, err := try()
	require.NoError(t, err)
	require.Equal(t, "ok", answer)
}
