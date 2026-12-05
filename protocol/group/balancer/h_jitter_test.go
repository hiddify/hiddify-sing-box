package balancer

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func hisJitter(delay, jitter uint16) *adapter.URLTestHistory {
	return &adapter.URLTestHistory{Delay: delay, Jitter: jitter, Time: time.Now()}
}

// With jitter_weight a member counts as delay + weight × jitter; without it, as its delay. A
// member that does not answer stays down, and an answering one never reaches TimeoutDelay.
func TestH_BalancerWithJitter(t *testing.T) {
	history := map[string]*adapter.URLTestHistory{
		"steady": hisJitter(80, 2),
		"swing":  hisJitter(60, 40),
		"down":   hisJitter(monitoring.TimeoutDelay, 5),
		"huge":   hisJitter(1000, 65000),
		"none":   nil,
	}
	require.Equal(t, history, withJitter(history, 0), "no weight: as measured")
	scored := withJitter(history, 2)
	require.EqualValues(t, 84, scored["steady"].Delay)
	require.EqualValues(t, 140, scored["swing"].Delay)
	require.EqualValues(t, monitoring.TimeoutDelay, scored["down"].Delay)
	require.Less(t, scored["huge"].Delay, monitoring.TimeoutDelay)
	require.Nil(t, scored["none"])
	require.EqualValues(t, 60, history["swing"].Delay, "the monitoring's history is not changed")
}

// The gaming mode: lowest-delay ranks by the jitter score, so the steady member wins over the
// one a little faster whose round trips swing.
func TestH_BalancerLowestDelayJitterWeight(t *testing.T) {
	defer func(stay time.Duration) { minStay = stay }(minStay)
	minStay = 0
	steady, swing := newFake("steady"), newFake("swing")
	s := NewLowestDelay(outs(swing, steady), option.BalancerOutboundOptions{})
	history := map[string]*adapter.URLTestHistory{"steady": hisJitter(80, 2), "swing": hisJitter(60, 40)}
	s.UpdateOutboundsInfo(history)
	require.Equal(t, "swing", s.Now(), "without the weight the faster one wins")

	s = NewLowestDelay(outs(swing, steady), option.BalancerOutboundOptions{})
	s.UpdateOutboundsInfo(withJitter(history, 2))
	require.Equal(t, "steady", s.Now())
}

// The stable mode: lowest-delay with tolerance_ratio 1 keeps the member while it answers, however
// fast another becomes, and leaves it only when it fails.
func TestH_BalancerLowestDelayStaysUntilDown(t *testing.T) {
	defer func(stay time.Duration) { minStay = stay }(minStay)
	minStay = 0
	a, b := newFake("a"), newFake("b")
	s := NewLowestDelay(outs(a, b), option.BalancerOutboundOptions{ToleranceRatio: 1})
	s.UpdateOutboundsInfo(map[string]*adapter.URLTestHistory{"a": his(300), "b": his(400)})
	require.Equal(t, "a", s.Now())
	s.UpdateOutboundsInfo(map[string]*adapter.URLTestHistory{"a": his(900), "b": his(5)})
	require.Equal(t, "a", s.Now(), "a still answers")
	s.UpdateOutboundsInfo(map[string]*adapter.URLTestHistory{"a": his(monitoring.TimeoutDelay), "b": his(5)})
	require.Equal(t, "b", s.Now(), "a is down")
}
