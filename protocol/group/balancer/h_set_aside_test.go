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

func refuses(text string) dialFunc {
	return func(context.Context, string, M.Socksaddr) (net.Conn, error) { return nil, errors.New(text) }
}

// carries answers a site's TLS handshake, not as TLS: an answer all the same (monitoring's siteAnswers).
func carries(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	near, far := net.Pipe()
	go func() {
		defer far.Close()
		if _, err := far.Read(make([]byte, 16<<10)); err == nil {
			_, _ = far.Write([]byte("HTTP/1.1 400 Bad Request"))
		}
	}()
	return near, nil
}

// tested waits for the tests of the members outdone too often.
func (s *Balancer) tested(t *testing.T) {
	require.Eventually(t, func() bool {
		s.aside.access.Lock()
		defer s.aside.access.Unlock()
		return len(s.aside.testing) == 0
	}, 5*time.Second, time.Millisecond)
}

// passed lets the gap between two counted failures of every member pass.
func (s *Balancer) passed(by time.Duration) {
	s.aside.access.Lock()
	defer s.aside.access.Unlock()
	for _, entry := range s.aside.outdone {
		entry.last = entry.last.Add(-by)
	}
	for tag, until := range s.aside.until {
		s.aside.until[tag] = until.Add(-by)
	}
}

func asideOptions() option.BalancerOutboundOptions {
	return option.BalancerOutboundOptions{
		Strategy:             StrategyLowestDelay,
		FailoverDelay:        badoption.Duration(testFailoverDelay),
		FailoverInvalidAfter: 5,
	}
}

// Two servers down one after the other: the third carries the connection.
func TestH_BalancerFailoverThird(t *testing.T) {
	ended := make(chan error, 2)
	a, b, c, d := newFake("a"), newFake("b"), newFake("c"), newFake("d")
	a.dial, b.dial, c.dial = silent(ended), silent(ended), echo("c", 0)
	lb, ctx := newFailoverBalancer(t, testFailoverDelay, a, b, c, d)
	metadata := &adapter.InboundContext{}
	start := time.Now()
	conn, member, failures, err := lb.dialWithFailover(adapter.WithContext(ctx, metadata), N.NetworkTCP, testDestination, a, 3)
	require.NoError(t, err)
	defer conn.Close()
	require.GreaterOrEqual(t, time.Since(start), 2*testFailoverDelay)
	require.Equal(t, "c", member.Tag())
	require.Equal(t, "c", metadata.GetRealOutbound())
	require.Len(t, failures, 2)
	require.Equal(t, "a", failures[0].member.Tag())
	require.Equal(t, "b", failures[1].member.Tag())
	for range 2 {
		select {
		case <-ended:
		case <-time.After(2 * time.Second):
			t.Fatal("a dial that lost goes on")
		}
	}

	// refusing servers cost no wait, and no more than three are asked
	a.dial, b.dial, c.dial = refuses("a"), refuses("b"), refuses("c")
	_, _, failures, err = lb.dialWithFailover(ctx, N.NetworkTCP, testDestination, a, 3)
	require.EqualError(t, err, "a")
	require.Len(t, failures, 3)
	require.Equal(t, int32(0), d.dialed.Load())
}

// The second that fails while the first is still silent makes room for the third at once.
func TestH_BalancerFailoverSecondRefuses(t *testing.T) {
	a, b, c := newFake("a"), newFake("b"), newFake("c")
	a.dial, b.dial, c.dial = silent(make(chan error, 1)), refuses("b"), echo("c", 0)
	lb, ctx := newFailoverBalancer(t, testFailoverDelay, a, b, c)
	start := time.Now()
	conn, member, _, err := lb.dialWithFailover(ctx, N.NetworkTCP, testDestination, a, 3)
	require.NoError(t, err)
	conn.Close()
	require.Equal(t, "c", member.Tag())
	require.Less(t, time.Since(start), 2*testFailoverDelay)
}

type addressedManager struct {
	*fakeOutboundManager
	addresses map[string]string
}

func (m *addressedManager) ServerAddress(tag string) string { return m.addresses[tag] }

// The next member is on another server when there is one: several proxies often share theirs.
func TestH_BalancerFailoverOtherServer(t *testing.T) {
	a, b, c := newFake("a"), newFake("b"), newFake("c")
	lb, _ := newFailoverBalancer(t, testFailoverDelay, a, b, c)
	lb.outbound = &addressedManager{lb.outbound.(*fakeOutboundManager), map[string]string{"a": "one", "b": "one", "c": "two"}}
	require.Equal(t, "c", lb.failoverMember([]adapter.Outbound{a}, N.NetworkTCP).Tag())
	require.Equal(t, "b", lb.failoverMember([]adapter.Outbound{a, c}, N.NetworkTCP).Tag())
	require.Nil(t, lb.failoverMember([]adapter.Outbound{a, b, c}, N.NetworkTCP))
}

// Five failures that another member made good set a member aside, for every strategy; its open
// connections stay. It comes back in time, by an answer, or with another network.
func TestH_BalancerSetAside(t *testing.T) {
	for _, strategy := range []string{StrategyLowestDelay, StrategyPool, StrategyRoundRobin, StrategyConsistentHashing, StrategyStickySessions} {
		t.Run(strategy, func(t *testing.T) {
			a, b := newFake("a"), newFake("b")
			a.dial, b.dial = refuses("broken"), carries
			options := asideOptions()
			options.Strategy = strategy
			options.InterruptExistConnections = true
			lb, _, _ := newMonitoredBalancer(t, options, a, b)
			history := map[string]*adapter.URLTestHistory{"a": his(50), "b": his(60)}
			lb.update(history)
			goes := func() map[string]bool {
				lb.update(history)
				tags := make(map[string]bool)
				for i := range 40 {
					metadata := adapter.InboundContext{Domain: string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example"}
					tags[lb.strategyFn.Select(metadata, N.NetworkTCP, true).Tag()] = true
				}
				return tags
			}
			// whether the strategy takes a for one that answers: a selection that moved to b may stay there
			valid := func() bool {
				lb.update(history)
				return answers(lb.results.Load().used["a"])
			}
			fail := func(times int) {
				for range times {
					lb.outdone("a", "b", "site.example", false)
					lb.passed(2 * outdoneGap)
				}
				lb.tested(t)
			}
			open, peer := net.Pipe()
			defer peer.Close()
			tracked := lb.memberGroup("a").NewConn(open, true)
			defer tracked.Close()

			fail(4)
			require.True(t, goes()["a"])
			lb.answeredThrough("a")
			fail(4)
			require.True(t, goes()["a"], "one carried in between: counted from the start")
			fail(1)
			require.Equal(t, map[string]bool{"b": true}, goes())
			require.Equal(t, 1, lb.memberGroup("a").Len(), "its open connections stay")

			lb.passed(defaultFailoverRest)
			require.True(t, valid(), "valid again after its rest")
			fail(5)
			require.False(t, valid())
			require.False(t, goes()["a"])
			lb.answeredThrough("a")
			require.True(t, valid(), "valid again by an answer")
			fail(5)
			require.False(t, valid())
			require.False(t, goes()["a"])
			lb.InterfaceUpdated(context.Background())
			require.True(t, valid(), "another network")
		})
	}
}

// The only member that works is used, set aside or not.
func TestH_BalancerSetAsideLast(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	a.dial, b.dial = refuses("broken"), carries
	lb, _, _ := newMonitoredBalancer(t, asideOptions(), a, b)
	for range 5 {
		lb.outdone("a", "b", "site.example", false)
		lb.passed(2 * outdoneGap)
	}
	lb.tested(t)
	lb.update(map[string]*adapter.URLTestHistory{"a": his(50), "b": his(60)})
	require.Equal(t, "b", lb.Now())
	require.Equal(t, "a", lb.failoverMember([]adapter.Outbound{b}, N.NetworkTCP).Tag(), "better than none")
	lb.update(map[string]*adapter.URLTestHistory{"a": his(50), "b": his(monitoring.TimeoutDelay)})
	require.Equal(t, "a", lb.Now())
}

// Failures of one moment count once, and so does one site.
func TestH_BalancerOutdoneCounts(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	a.dial, b.dial = refuses("broken"), carries
	lb, _, _ := newMonitoredBalancer(t, asideOptions(), a, b)
	aside := func() bool { members, _ := lb.membersAside(); return members["a"] }
	for range 50 {
		lb.outdone("a", "b", "site.example", false)
	}
	require.False(t, aside(), "a burst")
	lb.answeredThrough("a")
	for range 50 {
		lb.outdone("a", "b", "blocked.example", true)
		lb.passed(2 * outdoneGap)
	}
	require.False(t, aside(), "one site")
	for _, site := range []string{"1.example", "2.example", "3.example", "4.example"} {
		lb.tested(t)
		require.False(t, aside())
		lb.outdone("a", "b", site, true)
		lb.passed(2 * outdoneGap)
	}
	lb.tested(t)
	require.True(t, aside())
	lb.options.FailoverInvalidAfter = 0
	lb.InterfaceUpdated(context.Background())
	for range 9 {
		lb.outdone("a", "b", "site.example", false)
		lb.passed(2 * outdoneGap)
	}
	require.False(t, aside(), "off")
}

// The whole way, through the router's connection manager and the group's worker: the apps'
// connections fail through a, whose tests answer, and are carried by b. After five, a is not asked.
func TestH_BalancerSetAsideRouted(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	a.dial = refuses("broken")
	b.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if destination.Fqdn == "site.example" { // the test of a, with the site that failed
			return carries(ctx, network, destination)
		}
		return echo("ok", 0)(ctx, network, destination)
	}
	lb, monitor, ctx := newMonitoredBalancer(t, asideOptions(), a, b)
	service.MustRegister[adapter.DialObserver](ctx, monitor)
	manager := route.NewConnectionManager(ctx, log.NewNOPFactory().NewLogger("connection"))
	require.NoError(t, htest.Start(manager, adapter.StartStateInitialize))
	lb.connection = manager
	connect := func(site string) {
		app, inbound := net.Pipe()
		defer app.Close()
		lb.NewConnection(ctx, inbound, adapter.InboundContext{Network: N.NetworkTCP, Domain: site, Destination: testDestination}, func(error) {})
		require.NoError(t, app.SetDeadline(time.Now().Add(5*time.Second)))
		_, err := app.Write([]byte("hello"))
		require.NoError(t, err)
		answer := make([]byte, 2)
		_, err = io.ReadFull(app, answer)
		require.NoError(t, err)
		require.Equal(t, "ok", string(answer))
	}
	for i := range 5 {
		aside, _ := lb.membersAside()
		require.Empty(t, aside, i)
		connect("site.example")
		require.Eventually(t, func() bool { // the answer is noted once the app has it
			lb.aside.access.Lock()
			defer lb.aside.access.Unlock()
			entry := lb.aside.outdone["a"]
			return len(lb.aside.until) > 0 || len(lb.aside.testing) > 0 || entry != nil && entry.count == i+1
		}, 2*time.Second, time.Millisecond)
		lb.passed(2 * outdoneGap)
	}
	lb.tested(t)
	aside, back := lb.membersAside()
	require.True(t, aside["a"])
	require.Greater(t, back, time.Duration(0))
	select {
	case <-lb.aside.changed: // what the worker waits for
	default:
		t.Fatal("the worker was not told")
	}
	lb.update(map[string]*adapter.URLTestHistory{"a": his(50), "b": his(60)})
	dialed := a.dialed.Load()
	connect("other.example")
	require.Equal(t, dialed, a.dialed.Load())
}

// The worker takes a member set aside out, and back in when its rest is over.
func TestH_BalancerSetAsideWorker(t *testing.T) {
	options := asideOptions()
	options.FailoverRest = badoption.Duration(300 * time.Millisecond)
	options.FailoverInvalidAfter = 1
	a, b := newFake("a"), newFake("b")
	a.dial, b.dial = refuses("a"), carries
	lb, monitor, _ := newMonitoredBalancer(t, options, a, b)
	_ = monitor
	require.NoError(t, lb.PostStart())
	defer lb.Close()
	lb.outdone("a", "b", "site.example", false)
	require.Eventually(t, func() bool { members, _ := lb.membersAside(); return members["a"] && len(lb.aside.changed) == 0 }, 2*time.Second, time.Millisecond)
	require.Eventually(t, func() bool { members, _ := lb.membersAside(); return len(members) == 0 }, 2*time.Second, time.Millisecond)
}

// A site that fails everywhere is tried through its own member only.
func TestH_BalancerFailoverSiteDown(t *testing.T) {
	a, b, c := newFake("a"), newFake("b"), newFake("c")
	a.dial, b.dial, c.dial = refuses("a"), refuses("b"), refuses("c")
	options := asideOptions()
	options.SiteFailures = 1
	lb, monitor, ctx := newMonitoredBalancer(t, options, a, b, c)
	metadata := &adapter.InboundContext{Network: N.NetworkTCP, Domain: "down.example"}
	try := func() {
		_, err := lb.newFailoverOutbound(a, lb.siteMember(a, metadata), metadata).DialContext(adapter.WithContext(ctx, metadata), N.NetworkTCP, testDestination)
		require.EqualError(t, err, "a")
		monitor.ObserveDial("a", "down.example", err) // as the connection manager does
	}
	try()
	tests := b.dialed.Load()
	require.GreaterOrEqual(t, tests, int32(1))
	require.True(t, lb.siteDown("down.example"))
	first := a.dialed.Load()
	try()
	require.Greater(t, a.dialed.Load(), first)
	require.Equal(t, 1, lb.newFailoverOutbound(a, a, metadata).limit())
	require.Equal(t, 3, lb.newFailoverOutbound(a, a, &adapter.InboundContext{Domain: "up.example"}).limit())
}

// Five failures that another member made good have the member tested, and the test decides, not
// the count: one that carries a site again, or whose sites answer nowhere now, stays in use.
func TestH_BalancerOutdoneTestDecides(t *testing.T) {
	outdone := func(lb *Balancer) {
		for _, site := range []string{"1.example", "2.example", "3.example", "4.example", "5.example"} {
			lb.outdone("a", "b", site, false)
			lb.passed(2 * outdoneGap)
		}
	}
	history := map[string]*adapter.URLTestHistory{"a": his(50), "b": his(200)}
	for _, c := range []struct {
		name string
		a, b dialFunc
		kept bool
	}{
		{"one site answers through it", func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			if destination.Fqdn == "5.example" {
				return carries(ctx, network, destination)
			}
			return nil, errors.New("blocked")
		}, carries, true},
		{"the sites answer nowhere", refuses("a"), refuses("b"), true},
		{"it carries none of them", refuses("a"), carries, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			a, b := newFake("a"), newFake("b")
			a.dial, b.dial = c.a, c.b
			lb, _, _ := newMonitoredBalancer(t, asideOptions(), a, b)
			lb.update(history)
			outdone(lb)
			lb.tested(t)
			lb.update(history)
			if c.kept {
				require.Equal(t, "a", lb.Now())
			} else {
				require.Equal(t, "b", lb.Now())
			}
		})
	}

	// the member stays in use while the test runs, and a connection answered through it meanwhile, or
	// another network, makes the test's result old news
	for name, event := range map[string]func(lb *Balancer){
		"answered": func(lb *Balancer) { lb.answeredThrough("a") },
		"network":  func(lb *Balancer) { lb.InterfaceUpdated(context.Background()) },
	} {
		t.Run(name, func(t *testing.T) {
			release, ended := make(chan struct{}), make(chan struct{}, 16)
			a, b := newFake("a"), newFake("b")
			a.dial = func(context.Context, string, M.Socksaddr) (net.Conn, error) {
				<-release
				return nil, errors.New("a")
			}
			b.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
				ended <- struct{}{}
				return carries(ctx, network, destination)
			}
			lb, _, _ := newMonitoredBalancer(t, asideOptions(), a, b)
			outdone(lb)
			lb.update(history)
			require.Equal(t, "a", lb.Now(), "in use while it is tested")
			event(lb)
			close(release)
			select {
			case <-ended:
			case <-time.After(5 * time.Second):
				t.Fatal("the sites were not tried again")
			}
			require.Never(t, func() bool { members, _ := lb.membersAside(); return members["a"] }, 200*time.Millisecond, 5*time.Millisecond)
		})
	}
}
