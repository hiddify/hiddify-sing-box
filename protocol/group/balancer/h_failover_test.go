package balancer

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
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

const testFailoverDelay = 100 * time.Millisecond

type dialFunc = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error)

// silent is a server that takes the connection and never answers its handshake; ended hears
// that a dial through it was given up.
func silent(ended chan<- error) dialFunc {
	return func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		<-ctx.Done()
		ended <- ctx.Err()
		return nil, ctx.Err()
	}
}

// echo answers with its name first.
func echo(name string, after time.Duration) dialFunc {
	return func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		select {
		case <-time.After(after):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		near, far := net.Pipe()
		go func() {
			buffer := make([]byte, 16)
			if _, err := far.Read(buffer); err == nil {
				_, _ = far.Write([]byte(name))
			}
		}()
		return near, nil
	}
}

func newFailoverBalancer(t *testing.T, delay time.Duration, members ...*fakeOutbound) (*Balancer, context.Context) {
	list := make([]adapter.Outbound, 0, len(members))
	tags := make([]string, 0, len(members))
	history := make(map[string]*adapter.URLTestHistory)
	for i, member := range members {
		list = append(list, member)
		tags = append(tags, member.tag)
		history[member.tag] = his(uint16(50 + 100*i))
	}
	ctx, _ := newBalancerCtx(t, list...)
	ctx = service.ContextWith[adapter.ConnectionManager](ctx, route.NewConnectionManager(ctx, log.NewNOPFactory().NewLogger("connection")))
	out, err := NewLoadBalance(ctx, nil, log.NewNOPFactory().NewLogger("balancer"), "lb", option.BalancerOutboundOptions{
		Outbounds:     tags,
		Strategy:      StrategyLowestDelay,
		FailoverDelay: badoption.Duration(delay),
	})
	require.NoError(t, err)
	lb := out.(*Balancer)
	require.NoError(t, lb.Start())
	lb.update(history)
	require.Equal(t, members[0].tag, lb.Now())
	return lb, ctx
}

var testDestination = M.ParseSocksaddrHostPort("example.com", 443)

// A member that went silent no longer holds the connection until its handshake times out: the
// next best one carries it, as the connection's member, and the silent dial is given up.
func TestH_BalancerFailoverSilent(t *testing.T) {
	ended := make(chan error, 1)
	a, b, c := newFake("a"), newFake("b"), newFake("c")
	a.dial, b.dial, c.dial = silent(ended), echo("b", 0), echo("c", 0)
	lb, ctx := newFailoverBalancer(t, testFailoverDelay, a, b, c)
	metadata := &adapter.InboundContext{}
	start := time.Now()
	conn, err := lb.DialContext(adapter.WithContext(ctx, metadata), N.NetworkTCP, testDestination)
	require.NoError(t, err)
	defer conn.Close()
	require.GreaterOrEqual(t, time.Since(start), testFailoverDelay)
	require.Equal(t, "b", metadata.GetRealOutbound())
	require.Equal(t, int32(0), c.dialed.Load())
	require.Equal(t, 1, lb.memberGroup("b").Len())
	require.Equal(t, 0, lb.memberGroup("a").Len())
	require.Equal(t, "a", lb.Now(), "the test decides on the selection, not one connection")
	select {
	case err = <-ended:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(2 * time.Second):
		t.Fatal("the dial through the silent member goes on")
	}
}

// The router's connections, which are what the apps open, fail over too.
func TestH_BalancerFailoverRouted(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	a.dial, b.dial = silent(make(chan error, 1)), echo("b", 0)
	lb, ctx := newFailoverBalancer(t, testFailoverDelay, a, b)
	app, inbound := net.Pipe()
	defer app.Close()
	lb.NewConnection(ctx, inbound, adapter.InboundContext{Network: N.NetworkTCP, Destination: testDestination}, func(error) {})
	require.NoError(t, app.SetDeadline(time.Now().Add(5*time.Second)))
	_, err := app.Write([]byte("hello"))
	require.NoError(t, err)
	answer := make([]byte, 1)
	_, err = io.ReadFull(app, answer)
	require.NoError(t, err)
	require.Equal(t, "b", string(answer))
	// the member that carries it going down closes it
	lb.memberGroup("b").Interrupt(true)
	_, err = app.Read(answer)
	require.Error(t, err)
}

// What the connection manager learns of a connection counts for the member that carried it.
func TestH_BalancerFailoverCarrier(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	a.dial = silent(make(chan error, 2))
	lb, ctx := newFailoverBalancer(t, testFailoverDelay, a, b)
	o := lb.newFailoverOutbound(a, a, &adapter.InboundContext{Domain: "example.com"})
	require.Equal(t, "a", o.Tag())
	for range 2 { // the second dial of the connection does not wait for a again
		conn, err := o.DialContext(ctx, N.NetworkTCP, testDestination)
		require.NoError(t, err)
		conn.Close()
		require.Equal(t, "b", o.Tag())
	}
	require.Equal(t, int32(1), a.dialed.Load())
}

// A failed dial goes to the other member at once.
func TestH_BalancerFailoverFailed(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	a.dial = func(context.Context, string, M.Socksaddr) (net.Conn, error) { return nil, errors.New("broken a") }
	lb, ctx := newFailoverBalancer(t, time.Minute, a, b)
	conn, err := lb.DialContext(ctx, N.NetworkTCP, testDestination)
	require.NoError(t, err)
	conn.Close()
	// both fail: the error of the member that was chosen
	b.dial = func(context.Context, string, M.Socksaddr) (net.Conn, error) { return nil, errors.New("broken b") }
	_, err = lb.DialContext(ctx, N.NetworkTCP, testDestination)
	require.ErrorContains(t, err, "broken a")
	require.Equal(t, int32(2), b.dialed.Load())
}

// A slow member that still opens first keeps the connection, and the late one is closed.
func TestH_BalancerFailoverSlowMember(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	a.dial = echo("a", 2*testFailoverDelay)
	near, far := net.Pipe()
	b.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		<-ctx.Done()
		return near, nil // opened just as it was given up
	}
	lb, ctx := newFailoverBalancer(t, testFailoverDelay, a, b)
	metadata := &adapter.InboundContext{}
	conn, err := lb.DialContext(adapter.WithContext(ctx, metadata), N.NetworkTCP, testDestination)
	require.NoError(t, err)
	defer conn.Close()
	require.Equal(t, "a", metadata.GetRealOutbound())
	require.Equal(t, int32(1), b.dialed.Load())
	_ = far.SetReadDeadline(time.Now().Add(2 * time.Second)) // an error when it is closed already
	_, err = far.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF, "the connection that came late is left open")
}

// A canceled connection ends at once and is not tried elsewhere.
func TestH_BalancerFailoverCanceled(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	a.dial = silent(make(chan error, 1))
	lb, ctx := newFailoverBalancer(t, time.Minute, a, b)
	ctx, cancel := context.WithCancel(ctx)
	time.AfterFunc(50*time.Millisecond, cancel)
	_, err := lb.DialContext(ctx, N.NetworkTCP, testDestination)
	require.ErrorIs(t, err, context.Canceled)
	require.Equal(t, int32(0), b.dialed.Load())
}

// Right after a start no member was tested: a connection the first one fails goes to the next all the same.
func TestH_BalancerFailoverUntested(t *testing.T) {
	a, b, c := newFake("a"), newFake("b"), newFake("c")
	a.dial = func(context.Context, string, M.Socksaddr) (net.Conn, error) { return nil, errors.New("broken a") }
	lb, ctx := newFailoverBalancer(t, time.Minute, a, b, c)
	lb.update(map[string]*adapter.URLTestHistory{"a": {}, "b": {}, "c": {}})
	conn, err := lb.DialContext(ctx, N.NetworkTCP, testDestination)
	require.NoError(t, err)
	conn.Close()
	require.Equal(t, int32(1), a.dialed.Load())
	require.Equal(t, int32(1), b.dialed.Load()+c.dialed.Load())

	lb.update(map[string]*adapter.URLTestHistory{"a": his(50), "b": {}, "c": his(500)})
	require.Equal(t, "c", lb.failoverMember([]adapter.Outbound{a}, N.NetworkTCP).Tag(), "one that answered goes first")
	lb.update(map[string]*adapter.URLTestHistory{"a": {}, "b": his(65535), "c": {}})
	require.Equal(t, "c", lb.failoverMember([]adapter.Outbound{a}, N.NetworkTCP).Tag())
	require.Nil(t, lb.failoverMember([]adapter.Outbound{a, c}, N.NetworkTCP), "b failed its test")
}

// A member whose last test failed, and one that rests, are not tried, and nothing changes without the option.
func TestH_BalancerFailoverMember(t *testing.T) {
	a, b, c := newFake("a"), newFake("b"), newFake("c", N.NetworkTCP)
	lb, ctx := newFailoverBalancer(t, testFailoverDelay, a, b, c)
	require.Equal(t, "b", lb.failoverMember([]adapter.Outbound{a}, N.NetworkTCP).Tag())
	cached := his(10)
	cached.IsFromCache = true
	lb.update(map[string]*adapter.URLTestHistory{"a": his(50), "b": cached, "c": his(70)})
	require.Equal(t, "c", lb.failoverMember([]adapter.Outbound{a}, N.NetworkTCP).Tag())
	require.Equal(t, "b", lb.failoverMember([]adapter.Outbound{a, c}, N.NetworkTCP).Tag(), "one that answered in the last run, at worst")
	require.Equal(t, "b", lb.failoverMember([]adapter.Outbound{a}, N.NetworkUDP).Tag(), "c carries no UDP")
	lb.update(map[string]*adapter.URLTestHistory{"a": his(50), "b": his(65535)}) // c rests
	require.Nil(t, lb.failoverMember([]adapter.Outbound{a}, N.NetworkTCP))

	off, _ := newFailoverBalancer(t, 0, a, b)
	require.False(t, off.failsOver(a, N.NetworkTCP))
	a.dial = func(context.Context, string, M.Socksaddr) (net.Conn, error) { return nil, errors.New("broken a") }
	_, err := off.DialContext(ctx, N.NetworkTCP, testDestination)
	require.ErrorContains(t, err, "broken a")
	require.Equal(t, int32(0), b.dialed.Load())
}

// A connection the app gave up has its member not tested; one that found the member silent has.
func TestH_BalancerFailoverTestsMember(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	serverAddr := M.ParseSocksaddr(server.Listener.Addr().String())
	var tested atomic.Int32 // the dials of the tests of a
	healthy := func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, serverAddr.String())
	}
	a, b := newFake("a"), newFake("b")
	b.dial = healthy
	a.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if destination == serverAddr {
			tested.Add(1)
			return healthy(ctx, network, destination)
		}
		<-ctx.Done() // silent for the apps
		return nil, ctx.Err()
	}
	ctx, manager := newBalancerCtx(t, a, b)
	logger := log.NewNOPFactory().NewLogger("test")
	monitor, err := monitoring.NewOutboundMonitoring(ctx, logger, option.MonitoringOptions{
		URLs:           []string{server.URL},
		Workers:        2,
		RetestGap:      badoption.Duration(time.Millisecond),
		DebounceWindow: badoption.Duration(20 * time.Millisecond),
	})
	require.NoError(t, err)
	service.MustRegisterPtr(ctx, monitor)
	defer monitor.Close()
	out, err := NewLoadBalance(ctx, nil, logger, "lb", option.BalancerOutboundOptions{
		Outbounds:      []string{"a", "b"},
		Strategy:       StrategyLowestDelay,
		ToleranceRatio: 1, // stays on a
		FailoverDelay:  badoption.Duration(testFailoverDelay),
	})
	require.NoError(t, err)
	lb := out.(*Balancer)
	manager.list = append(manager.list, lb)
	require.NoError(t, htest.Start(monitor, adapter.StartStateInitialize))
	require.NoError(t, lb.Start())
	require.NoError(t, lb.PostStart())
	require.NoError(t, htest.Start(monitor, adapter.StartStatePostStart))
	require.Eventually(t, func() bool {
		return lb.failoverMember([]adapter.Outbound{a}, N.NetworkTCP) != nil && lb.failoverMember([]adapter.Outbound{b}, N.NetworkTCP) != nil
	}, 5*time.Second, 10*time.Millisecond)
	time.Sleep(500 * time.Millisecond) // the first cycle is over
	before := tested.Load()

	canceled, cancel := context.WithCancel(ctx)
	time.AfterFunc(testFailoverDelay/4, cancel)
	_, _, _, err = lb.dialWithFailover(canceled, N.NetworkTCP, testDestination, a, 2)
	require.ErrorIs(t, err, context.Canceled)
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, before, tested.Load(), "a canceled connection had its member tested")

	conn, member, _, err := lb.dialWithFailover(ctx, N.NetworkTCP, testDestination, a, 2)
	require.NoError(t, err)
	conn.Close()
	require.Equal(t, "b", member.Tag())
	require.Eventually(t, func() bool { return tested.Load() > before }, 5*time.Second, 10*time.Millisecond)
}
