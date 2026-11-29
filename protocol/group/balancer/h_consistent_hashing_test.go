package balancer

import (
	"fmt"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// The options hiddify-core gives the balancer: no max_retry.
var coreHashOptions = option.BalancerOutboundOptions{Strategy: StrategyConsistentHashing, DelayAcceptableRatio: 2}

func hashSites() []adapter.InboundContext {
	sites := make([]adapter.InboundContext, 100)
	for i := range sites {
		sites[i] = adapter.InboundContext{Domain: fmt.Sprint("site", i, ".example")}
	}
	return sites
}

func newTestedHash(t *testing.T, options option.BalancerOutboundOptions) *ConsistentHashing {
	t.Helper()
	s := NewConsistentHashing(outs(newFake("a"), newFake("b"), newFake("c")), options)
	s.UpdateOutboundsInfo(map[string]*adapter.URLTestHistory{"a": his(100), "b": his(110), "c": his(120)})
	return s
}

// Each site goes to its own member: with max_retry unset, the loop over the site's own member ran
// zero times and every site went to the first working member.
func TestH_ConsistentHashingSpreadsSites(t *testing.T) {
	s := newTestedHash(t, coreHashOptions)
	used := map[string]int{}
	for _, site := range hashSites() {
		used[s.Select(site, N.NetworkTCP, true).Tag()]++
	}
	require.Len(t, used, 3, "sites per member: %v", used)
}

// A site keeps its member when the balancer is made again, as on a reconnect: the hash had a random
// seed per balancer. max_retry is set so that each site's own member is used, whatever its default.
func TestH_ConsistentHashingStableAcrossReconnects(t *testing.T) {
	options := coreHashOptions
	options.MaxRetry = 3
	first, second := newTestedHash(t, options), newTestedHash(t, options)
	moved := 0
	for _, site := range hashSites() {
		if first.Select(site, N.NetworkTCP, true).Tag() != second.Select(site, N.NetworkTCP, true).Tag() {
			moved++
		}
	}
	require.Zero(t, moved, "sites on another member after a reconnect")
}

// A site whose member is down goes to a working one, and the others keep theirs.
func TestH_ConsistentHashingMemberDown(t *testing.T) {
	s := newTestedHash(t, coreHashOptions)
	before := map[string]string{}
	for _, site := range hashSites() {
		before[site.Domain] = s.Select(site, N.NetworkTCP, true).Tag()
	}
	s.UpdateOutboundsInfo(map[string]*adapter.URLTestHistory{"a": his(100), "b": timeout(), "c": his(120)})
	for _, site := range hashSites() {
		tag := s.Select(site, N.NetworkTCP, true).Tag()
		require.NotEqual(t, "b", tag, site.Domain)
		if before[site.Domain] != "b" {
			require.Equal(t, before[site.Domain], tag, site.Domain)
		}
	}
}
