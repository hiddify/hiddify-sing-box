package balancer

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// sends notes connections sent to member two seconds apart, the last one now: x is lost, after waiting that
// long for the member, and any other letter is carried by it.
func (s *Balancer) sends(member string, pattern string, waited time.Duration) {
	at := time.Now().Add(-2 * time.Second * time.Duration(len(pattern)-1))
	for _, connection := range pattern {
		conn := sentConn{at: at}
		if connection == 'x' {
			conn.lost, conn.waited = true, waited
		}
		s.noteSent(member, conn)
		at = at.Add(2 * time.Second)
	}
}

func (s *Balancer) isAside(member string) bool {
	members, _ := s.membersAside()
	return members[member]
}

// A server that loses a part of its connections answers its pings, and some of the sites that failed: no
// test found it, and every connection it lost waited for another one. It is left for that, whatever the
// strategy, and one more connection answered through it does not bring it back.
func TestH_BalancerLeavesLossyMember(t *testing.T) {
	for _, strategy := range []string{StrategyLowestDelay, StrategyPool, StrategyRoundRobin, StrategyConsistentHashing, StrategyStickySessions} {
		t.Run(strategy, func(t *testing.T) {
			options := asideOptions()
			options.Strategy = strategy
			options.ToleranceRatio = 1 // hiddify-core's stable goal: a member stays while it answers
			lb, _, _ := newMonitoredBalancer(t, options, newFake("a"), newFake("b"))
			history := map[string]*adapter.URLTestHistory{"a": his(40), "b": his(150)}
			lb.update(history)
			valid := func() bool {
				lb.update(history)
				return answers(lb.results.Load().used["a"])
			}
			open, peer := net.Pipe()
			defer peer.Close()
			tracked := lb.memberGroup("a").NewConn(open, true)
			defer tracked.Close()

			lb.sends("a", "..x..x...x..x", 4*time.Second)
			require.True(t, valid(), "four of thirteen")
			lb.sends("a", "x", 4*time.Second)
			require.False(t, valid(), "the fifth")
			for i := range 40 {
				metadata := adapter.InboundContext{Domain: string(rune('a'+i%26)) + string(rune('a'+i/26)) + ".example"}
				require.Equal(t, "b", lb.strategyFn.Select(metadata, N.NetworkTCP, true).Tag())
			}
			require.Equal(t, 1, lb.memberGroup("a").Len(), "its open connections stay")
			lb.answeredThrough("a")
			require.False(t, valid(), "it always carried some")

			lb.passed(defaultFailoverRest)
			require.True(t, valid(), "valid again after its rest")
			lb.sends("a", "x", 4*time.Second)
			require.True(t, valid(), "judged by what it does now")
			lb.sends("a", ".x.x.x.x.x", 4*time.Second)
			require.False(t, valid())
			lb.InterfaceUpdated(context.Background())
			require.True(t, valid(), "another network")
			lb.sends("a", "x", 4*time.Second)
			require.True(t, valid(), "nothing is left of the last one")
		})
	}
}

// What does not make a member one that loses connections.
func TestH_BalancerKeepsMember(t *testing.T) {
	const good = "...................."
	for _, c := range []struct {
		name    string
		pattern string
		waited  time.Duration
		b       uint16
	}{
		{"a few of many", good + "x........x........x........x........x........x", 4 * time.Second, 150},
		{"one outage", good + "xxxxxxxxxxxxxxxxxxxx" + good, 4 * time.Second, 150},
		{"two outages", good + "xxxxx" + "....." + "xxxxxx" + good, 4 * time.Second, 150},
		{"refused at once", ".x.x.x.x.x.x.x.x.x", 60 * time.Millisecond, 150},
		{"the other one is slower still", ".x.x.x.x.x.x.x.x.x", 4 * time.Second, 3000},
	} {
		t.Run(c.name, func(t *testing.T) {
			lb, _, _ := newMonitoredBalancer(t, asideOptions(), newFake("a"), newFake("b"))
			lb.update(map[string]*adapter.URLTestHistory{"a": his(40), "b": his(c.b)})
			lb.sends("a", c.pattern, c.waited)
			require.False(t, lb.isAside("a"))
		})
	}

	t.Run("the connections of one page", func(t *testing.T) {
		lb, _, _ := newMonitoredBalancer(t, asideOptions(), newFake("a"), newFake("b"))
		lb.update(map[string]*adapter.URLTestHistory{"a": his(40), "b": his(150)})
		now := time.Now()
		for i := range 20 {
			lb.noteSent("a", sentConn{at: now.Add(time.Duration(i) * time.Millisecond), lost: i%2 == 0, waited: 4 * time.Second})
		}
		require.False(t, lb.isAside("a"))
	})
	t.Run("off", func(t *testing.T) {
		options := asideOptions()
		options.FailoverInvalidAfter = 0
		lb, _, _ := newMonitoredBalancer(t, options, newFake("a"), newFake("b"))
		lb.update(map[string]*adapter.URLTestHistory{"a": his(40), "b": his(150)})
		lb.sends("a", ".x.x.x.x.x.x", 4*time.Second)
		require.False(t, lb.isAside("a"))
	})
	t.Run("no other member answers", func(t *testing.T) {
		lb, _, _ := newMonitoredBalancer(t, asideOptions(), newFake("a"), newFake("b"))
		lb.update(map[string]*adapter.URLTestHistory{"a": his(40), "b": his(65535)})
		lb.sends("a", ".x.x.x.x.x.x", 4*time.Second)
		require.False(t, lb.isAside("a"))
	})
}

// The connections end in another order than they were sent: one that was lost is answered seconds after those
// sent after it. An outage must not look like connections lost now and then for that.
func TestH_BalancerLossesByTimeSent(t *testing.T) {
	lb, _, _ := newMonitoredBalancer(t, asideOptions(), newFake("a"), newFake("b"))
	lb.update(map[string]*adapter.URLTestHistory{"a": his(40), "b": his(150)})
	start := time.Now().Add(-30 * time.Second)
	lost := func(second int) {
		lb.noteSent("a", sentConn{at: start.Add(time.Duration(second) * time.Second), lost: true, waited: 4 * time.Second})
	}
	carried := func(second int) {
		lb.noteSent("a", sentConn{at: start.Add(time.Duration(second) * time.Second)})
	}
	for second := range 4 { // the outage is over after 8 seconds; what was sent in its last ones is answered among the next
		lost(second)
	}
	for second := 4; second < 8; second++ {
		carried(second + 4)
		lost(second)
	}
	require.False(t, lb.isAside("a"))
	require.Equal(t, 1, func() int { _, stretches, _ := losses(lb.aside.sent["a"]); return stretches }())
}

// On a line that loses connections whatever the server, the group does not go through all its servers, one after the
// other: once a third one loses them too, or none is left that does not, all are valid again, and no more is held
// against any until the network changes.
func TestH_BalancerNetworkLosesConnections(t *testing.T) {
	const lossy = ".x.x.x.x.x"
	for _, members := range [][]string{{"a", "b"}, {"a", "b", "c"}, {"a", "b", "c", "d", "e"}} {
		t.Run(members[len(members)-1], func(t *testing.T) {
			var fakes []*fakeOutbound
			history := make(map[string]*adapter.URLTestHistory)
			for i, tag := range members {
				fakes = append(fakes, newFake(tag))
				history[tag] = his(uint16(40 + 10*i))
			}
			lb, _, _ := newMonitoredBalancer(t, asideOptions(), fakes...)
			lb.update(history)
			moves := 0
			for range 3 * len(members) {
				now := lb.Now()
				lb.sends(now, lossy, 4*time.Second)
				lb.update(history)
				if lb.Now() != now {
					moves++
				}
			}
			require.LessOrEqual(t, moves, 3)
			members, _ := lb.membersAside()
			require.Empty(t, members)
			// a stays now: it is not judged by the network's losses
			lb.sends("a", lossy, 4*time.Second)
			require.False(t, lb.isAside("a"))

			lb.InterfaceUpdated(context.Background())
			lb.sends("a", lossy, 4*time.Second)
			require.True(t, lb.isAside("a"), "another network: the server again")
		})
	}
}

// The whole way, through the router's connection manager: a loses every other connection, its handshake is
// silent, and b carries those. The others a carries itself, so it never fails five in a row.
func TestH_BalancerLeavesLossyMemberRouted(t *testing.T) {
	a, b := newFake("a"), newFake("b")
	var asked atomic.Int32 // by the apps: its pings go to another host
	a.dial = func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if destination == testDestination && asked.Add(1)%2 == 0 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		return echo("ok", 0)(ctx, network, destination)
	}
	b.dial = echo("ok", 0)
	options := asideOptions()
	options.FailoverDelay = badoption.Duration(300 * time.Millisecond)
	lb, monitor, ctx := newMonitoredBalancer(t, options, a, b)
	service.MustRegister[adapter.DialObserver](ctx, monitor)
	manager := route.NewConnectionManager(ctx, log.NewNOPFactory().NewLogger("connection"))
	require.NoError(t, htest.Start(manager, adapter.StartStateInitialize))
	lb.connection = manager
	lb.update(map[string]*adapter.URLTestHistory{"a": his(5), "b": his(6)})
	connect := func() {
		app, inbound := net.Pipe()
		defer app.Close()
		lb.NewConnection(ctx, inbound, adapter.InboundContext{Network: N.NetworkTCP, Domain: "site.example", Destination: testDestination}, func(error) {})
		require.NoError(t, app.SetDeadline(time.Now().Add(5*time.Second)))
		_, err := app.Write([]byte("hello"))
		require.NoError(t, err)
		answer := make([]byte, 2)
		_, err = io.ReadFull(app, answer)
		require.NoError(t, err)
	}
	noted := func() (count int) {
		lb.aside.access.Lock()
		defer lb.aside.access.Unlock()
		return len(lb.aside.sent["a"])
	}
	for i := range 10 {
		require.False(t, lb.isAside("a"), i)
		connect()
		require.Eventually(t, func() bool { return lb.isAside("a") || noted() == i+1 }, 2*time.Second, time.Millisecond)
		lb.aside.access.Lock() // as if they were sent seconds apart
		for j := range lb.aside.sent["a"] {
			lb.aside.sent["a"][j].at = lb.aside.sent["a"][j].at.Add(-2 * time.Second)
		}
		lb.aside.access.Unlock()
	}
	require.True(t, lb.isAside("a"))
	select {
	case <-lb.aside.changed: // what the worker waits for
	default:
		t.Fatal("the worker was not told")
	}
	lb.update(map[string]*adapter.URLTestHistory{"a": his(5), "b": his(6)})
	require.Equal(t, "b", lb.Now())
	before := asked.Load()
	start := time.Now()
	for range 5 {
		connect()
	}
	require.Less(t, time.Since(start), 300*time.Millisecond, "none waits any more")
	require.Equal(t, before, asked.Load())
}
