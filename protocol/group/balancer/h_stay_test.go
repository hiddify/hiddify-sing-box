package balancer

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// The member that took the selection stays for minStay, and then the best known takes it, also when no
// result comes in after that: the next cycle is an hour away here. The group stayed on the slow one
// until then (hiddify-app #3178).
func TestH_BalancerLooksAgainWhenTheStayIsOver(t *testing.T) {
	defer func(stay time.Duration) { minStay = stay }(minStay)
	minStay = 800 * time.Millisecond
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	address := M.ParseSocksaddr(server.Listener.Addr().String())
	// each round trip through the member takes this long
	through := func(delay time.Duration) func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		return func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			if destination != address {
				return nil, errors.New("unreachable")
			}
			var dialer net.Dialer
			conn, err := dialer.DialContext(ctx, network, destination.String())
			if err != nil {
				return nil, err
			}
			return &slowConn{Conn: conn, delay: delay}, nil
		}
	}
	dead, slow, fast := newFake("dead"), newFake("slow"), newFake("fast")
	dead.dial = func(context.Context, string, M.Socksaddr) (net.Conn, error) { return nil, errors.New("dead") }
	slow.dial, fast.dial = through(200*time.Millisecond), through(20*time.Millisecond)

	ctx, manager := newBalancerCtx(t, dead, slow, fast)
	logger := log.NewNOPFactory().NewLogger("test")
	monitor, err := monitoring.NewOutboundMonitoring(ctx, logger, option.MonitoringOptions{
		URLs:           []string{server.URL + "/generate_204"},
		Interval:       badoption.Duration(time.Hour),
		Workers:        1, // one after the other: the fast one answers last
		DebounceWindow: badoption.Duration(5 * time.Millisecond),
	})
	require.NoError(t, err)
	service.MustRegisterPtr(ctx, monitor)
	defer monitor.Close()
	out, err := NewLoadBalance(ctx, nil, logger, "lb", option.BalancerOutboundOptions{Outbounds: []string{"dead", "slow", "fast"}, Strategy: StrategyLowestDelay})
	require.NoError(t, err)
	lb := out.(*Balancer)
	defer lb.Close()
	manager.list = append(manager.list, lb)
	require.NoError(t, htest.Start(monitor, adapter.StartStateInitialize))
	require.NoError(t, lb.Start())
	require.NoError(t, lb.PostStart())
	require.NoError(t, htest.Start(monitor, adapter.StartStatePostStart))

	require.Eventually(t, func() bool { return lb.Now() == "slow" }, 3*time.Second, time.Millisecond, "the first that answers")
	taken := time.Now()
	require.Eventually(t, func() bool {
		result := monitor.OutboundsHistory("lb")["fast"]
		return result != nil && monitoring.Worked(result.Delay, result.IsFromCache)
	}, 3*time.Second, time.Millisecond)
	time.Sleep(100 * time.Millisecond) // the group has the result
	require.Equal(t, "slow", lb.Now(), "it stays for now")
	require.Eventually(t, func() bool { return lb.Now() == "fast" }, 3*time.Second, time.Millisecond, "the stay is over: the best known takes the selection")
	require.GreaterOrEqual(t, time.Since(taken), minStay-50*time.Millisecond)
}

// The group looks again for a faster member that was turned down for the stay, and for nothing else.
func TestH_LowestDelayStayLeft(t *testing.T) {
	s := NewLowestDelay(outs(newFake("a"), newFake("b")), option.BalancerOutboundOptions{})
	s.stay = 100 * time.Millisecond
	require.False(t, looksAgain(s), "nothing was chosen")
	s.UpdateOutboundsInfo(hHistory{"a": timeout(), "b": his(300)})
	require.Equal(t, "b", s.Now())
	require.False(t, looksAgain(s), "no other one answers")
	s.UpdateOutboundsInfo(hHistory{"a": his(290), "b": his(300)})
	require.False(t, looksAgain(s), "not faster by the tolerance: the stay is not what keeps b")
	s.UpdateOutboundsInfo(hHistory{"a": his(50), "b": his(300)})
	require.Equal(t, "b", s.Now())
	left, turnedDown := s.stayLeft()
	require.True(t, turnedDown)
	require.Greater(t, left, time.Duration(0))
	require.LessOrEqual(t, left, s.stay)
	time.Sleep(left)
	require.True(t, looksAgain(s), "over: the group looks once ...")
	require.False(t, looksAgain(s), "... not again and again")
	s.UpdateOutboundsInfo(hHistory{"a": his(50), "b": his(300)})
	require.Equal(t, "a", s.Now())
	require.False(t, looksAgain(s))
}

// The stay may end after the strategy turned the faster member down and before the group sets its timer: it looks
// again at once then. It did not, and stayed on the slow member until the next result.
func TestH_BalancerStayOverBeforeTheTimer(t *testing.T) {
	s := NewLowestDelay(outs(newFake("a"), newFake("b")), option.BalancerOutboundOptions{})
	s.stay = 100 * time.Millisecond
	s.UpdateOutboundsInfo(hHistory{"a": timeout(), "b": his(300)})
	s.UpdateOutboundsInfo(hHistory{"a": his(50), "b": his(300)})
	require.Equal(t, "b", s.Now())
	time.Sleep(s.stay)
	lb := &Balancer{strategyFn: s}
	select {
	case <-lb.stayOver():
	case <-time.After(time.Second):
		t.Fatal("the group does not look again")
	}
	require.Nil(t, lb.stayOver(), "once, also when a running cycle holds the selection and the strategy is not asked")
}

// Both networks move in the one round after the stay. When TCP was looked at first, its move started the stay
// again for UDP, whose connections went on through the slow member.
func TestH_LowestDelayMovesBothNetworks(t *testing.T) {
	for range 30 { // the networks are gone through in any order
		s := NewLowestDelay(outs(newFake("a"), newFake("b")), option.BalancerOutboundOptions{})
		s.stay = time.Minute
		s.UpdateOutboundsInfo(hHistory{"a": timeout(), "b": his(300)})
		s.switchedAt = time.Now().Add(-2 * time.Minute)
		s.UpdateOutboundsInfo(hHistory{"a": his(50), "b": his(300)})
		for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
			require.Equal(t, "a", s.Select(adapter.InboundContext{}, network, true).Tag(), network)
		}
	}
}

func looksAgain(s *LowestDelay) bool {
	_, turnedDown := s.stayLeft()
	return turnedDown
}

type slowConn struct {
	net.Conn
	delay time.Duration
}

func (c *slowConn) Write(p []byte) (int, error) {
	time.Sleep(c.delay)
	return c.Conn.Write(p)
}
