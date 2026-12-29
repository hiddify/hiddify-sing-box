package balancer

import (
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/option"

	"github.com/stretchr/testify/require"
)

func TestH_InUse(t *testing.T) {
	members := outs(newFake("a"), newFake("b"), newFake("c"), newFake("d"))
	results := map[string]*adapter.URLTestHistory{"a": his(300), "b": his(100), "c": his(200), "d": his(250)}
	group := func(options option.BalancerOutboundOptions, strategy Strategy) *Balancer {
		strategy.UpdateOutboundsInfo(results)
		return &Balancer{options: options, strategyFn: strategy}
	}

	lowest := option.BalancerOutboundOptions{Strategy: StrategyLowestDelay}
	require.Equal(t, []string{"b"}, group(lowest, NewLowestDelay(members, lowest)).InUse())

	one := option.BalancerOutboundOptions{Strategy: StrategyPool, Pool: 1}
	first, err := NewPool(members, one)
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, group(one, first).InUse(), "the first member that works")

	robin := option.BalancerOutboundOptions{Strategy: StrategyRoundRobin}
	require.Empty(t, group(robin, NewRoundRobin(members, robin)).InUse(), "each connection goes to another one")

	three := option.BalancerOutboundOptions{Strategy: StrategyPool}
	pool, err := NewPool(members, three)
	require.NoError(t, err)
	spread := group(three, pool)
	require.Equal(t, []string{"a", "b", "c"}, spread.InUse())

	// a and c die and only d can take a slot: the dead member that keeps its slot is not in use
	down := his(monitoring.TimeoutDelay)
	pool.UpdateOutboundsInfo(map[string]*adapter.URLTestHistory{"a": down, "b": his(100), "c": down, "d": his(250)})
	require.Equal(t, []string{"d", "b"}, spread.InUse())

	pool.UpdateOutboundsInfo(map[string]*adapter.URLTestHistory{"a": down, "b": down, "c": down, "d": down})
	require.Empty(t, spread.InUse())

	require.Empty(t, (&Balancer{options: three}).InUse(), "not started yet")
}
