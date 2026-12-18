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
func TestH_BalancerScoredJitter(t *testing.T) {
	history := map[string]*adapter.URLTestHistory{
		"steady": hisJitter(80, 2),
		"swing":  hisJitter(60, 40),
		"down":   hisJitter(monitoring.TimeoutDelay, 5),
		"huge":   hisJitter(1000, 65000),
		"none":   nil,
	}
	require.Equal(t, history, scored(history, 0, 0), "no weight: as measured")
	scored := scored(history, 2, 0)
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
	s.UpdateOutboundsInfo(scored(history, 2, 0))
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

func hisTransfer(delay uint16, transfer *bool) *adapter.URLTestHistory {
	return &adapter.URLTestHistory{Delay: delay, Transfer: transfer, Time: time.Now()}
}

// Once a member passed the transfer check, one that failed it ranks behind every member that did
// not fail (unchecked ones too), in its own order; one that does not answer stays down.
func TestH_BalancerScoredTransfer(t *testing.T) {
	yes, no := true, false
	history := map[string]*adapter.URLTestHistory{
		"fast-fails":   hisTransfer(20, &no),
		"faster-fails": hisTransfer(10, &no),
		"passes":       hisTransfer(90, &yes),
		"unchecked":    hisTransfer(300, nil),
		"down":         hisTransfer(monitoring.TimeoutDelay, &yes),
	}
	result := scored(history, 0, 0)
	require.Greater(t, result["faster-fails"].Delay, result["unchecked"].Delay)
	require.Greater(t, result["fast-fails"].Delay, result["faster-fails"].Delay)
	require.EqualValues(t, 90, result["passes"].Delay)
	require.EqualValues(t, 300, result["unchecked"].Delay)
	require.EqualValues(t, monitoring.TimeoutDelay, result["down"].Delay)
	require.EqualValues(t, 10, history["faster-fails"].Delay, "the monitoring's history is not changed")

	s := NewLowestDelay(outs(newFake("faster-fails"), newFake("passes")), option.BalancerOutboundOptions{})
	s.UpdateOutboundsInfo(result)
	require.Equal(t, "passes", s.Now())
}

// Before any member passed, the endpoint may be what failed: a failed check counts for nothing.
// A member that passed but does not answer now proves nothing either.
func TestH_BalancerScoredTransferNonePassed(t *testing.T) {
	yes, no := true, false
	history := map[string]*adapter.URLTestHistory{
		"a":    hisTransfer(10, &no),
		"b":    hisTransfer(90, &no),
		"down": hisTransfer(monitoring.TimeoutDelay, &yes),
	}
	require.Equal(t, history, scored(history, 0, 0))
}

// Lowest-delay leaves the member it uses once that member failed the transfer check, for the best
// one that did not, whatever the tolerance and the stay. By the score alone it stayed: at 40 ms
// beside members at 200 and 210 ms it scored 250, not slower than the best by more than the
// tolerance; with tolerance_ratio 1 (the stable goal) no score left it; and a member chosen less
// than the stay ago was kept until the next cycle. Before a member passed, the check counts for
// nothing and the tolerance holds.
func TestH_BalancerLowestDelayLeavesFailedTransfer(t *testing.T) {
	defer func(stay time.Duration) { minStay = stay }(minStay)
	yes, no := true, false
	for name, options := range map[string]option.BalancerOutboundOptions{
		"default tolerance": {},
		"tolerance ratio":   {Tolerance: 30, ToleranceRatio: 0.2},
		"stable":            {Tolerance: 30, ToleranceRatio: 1},
	} {
		for _, stay := range []time.Duration{0, time.Hour} {
			minStay = stay
			s := NewLowestDelay(outs(newFake("fails"), newFake("slow"), newFake("carries")), options)
			s.UpdateOutboundsInfo(scored(map[string]*adapter.URLTestHistory{"slow": his(210), "fails": his(40), "carries": his(200)}, 0, 0))
			require.Equal(t, "fails", s.Now(), name)
			s.switchedAt = time.Now() // as chosen with a real ping just now: within the stay

			s.UpdateOutboundsInfo(scored(map[string]*adapter.URLTestHistory{"slow": his(210), "fails": hisTransfer(40, &no), "carries": hisTransfer(200, &no)}, 0, 0))
			require.Equal(t, "fails", s.Now(), name+": no member passed, the check counts for nothing")

			s.UpdateOutboundsInfo(scored(map[string]*adapter.URLTestHistory{"slow": his(210), "fails": hisTransfer(40, &no), "carries": hisTransfer(200, &yes)}, 0, 0))
			require.Equal(t, "carries", s.Now(), name+": the member in use failed the transfer check")

			s.UpdateOutboundsInfo(scored(map[string]*adapter.URLTestHistory{"slow": his(210), "fails": hisTransfer(40, &no), "carries": hisTransfer(200, &yes)}, 0, 0))
			require.Equal(t, "carries", s.Now(), name+": the failed member does not take the selection back")
		}
	}
}

// The transfer check goes after the jitter score: the failed member is behind the worst score.
func TestH_BalancerScoredJitterAndTransfer(t *testing.T) {
	yes, no := true, false
	history := map[string]*adapter.URLTestHistory{
		"fails":  {Delay: 10, Transfer: &no},
		"swing":  {Delay: 50, Jitter: 100, Transfer: &yes},
		"steady": {Delay: 80, Jitter: 2},
	}
	result := scored(history, 2, 0)
	require.EqualValues(t, 250, result["swing"].Delay)
	require.EqualValues(t, 84, result["steady"].Delay)
	require.EqualValues(t, 260, result["fails"].Delay)
}

// The settle keeps the connections of the members the strategy uses, by the score it ranks them
// by. It read the delays as measured: the member that failed the transfer check, the fastest by
// its ping, was then the only one in use, and the connections of the member the strategy had
// moved to were closed.
func TestH_BalancerSettleByScore(t *testing.T) {
	yes, no := true, false
	f := newStable(t, option.BalancerOutboundOptions{Strategy: StrategyRoundRobin, InterruptExistConnections: true})
	history := map[string]*adapter.URLTestHistory{"a": hisTransfer(10, &no), "b": hisTransfer(500, &yes)}
	f.lb.update(history)
	first, second := f.dial(t), f.dial(t) // round robin: one through each member
	f.lb.settle(history)
	require.True(t, f.lb.settled.Load())
	requireOpen(t, first, "both members are within the acceptable delay by their score")
	requireOpen(t, second, "both members are within the acceptable delay by their score")
}

// With transfer_weight a member counts as its delay plus the time its transfer check took
// (hiddify-app #2939): the member with the lowest ping that moves the check's sizes slowly no
// longer wins over a faster carrier. A member with no time counts as the slowest measured one;
// a failed member stays behind all; without the weight, or without a measured time, the delay
// alone ranks.
func TestH_BalancerScoredTransferTime(t *testing.T) {
	yes, no := true, false
	history := map[string]*adapter.URLTestHistory{
		"lowPingSlow":  {Delay: 179, Transfer: &yes, TransferTime: 8000},
		"highPingFast": {Delay: 334, Transfer: &yes, TransferTime: 600},
		"unchecked":    {Delay: 400},
		"fails":        {Delay: 100, Transfer: &no},
	}
	require.Equal(t, history["lowPingSlow"].Delay, scored(history, 0, 0)["lowPingSlow"].Delay, "no weight: the transfer time counts for nothing")
	result := scored(history, 0, 1)
	require.EqualValues(t, 8179, result["lowPingSlow"].Delay)
	require.EqualValues(t, 934, result["highPingFast"].Delay)
	require.EqualValues(t, 8400, result["unchecked"].Delay, "no time: counts as the slowest measured")
	require.Greater(t, result["fails"].Delay, result["unchecked"].Delay, "a failed member stays behind")
	require.EqualValues(t, 179, history["lowPingSlow"].Delay, "the monitoring's history is not changed")

	untimed := map[string]*adapter.URLTestHistory{"a": his(50), "b": his(80)}
	require.Equal(t, untimed, scored(untimed, 0, 1), "nothing measured: as measured")

	defer func(stay time.Duration) { minStay = stay }(minStay)
	minStay = 0
	s := NewLowestDelay(outs(newFake("lowPingSlow"), newFake("highPingFast"), newFake("unchecked"), newFake("fails")),
		option.BalancerOutboundOptions{Tolerance: 50, ToleranceRatio: 0.3, TransferWeight: 1})
	s.UpdateOutboundsInfo(scored(history, 0, 1))
	require.Equal(t, "highPingFast", s.Now())
}
