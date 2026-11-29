package balancer

import (
	"hash/fnv" //H
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
)

// defaultMaxRetry is used when max_retry is unset, as mihomo's: at 0 the loop over the site's own
// member ran zero times, and every site went to the first working member.
const defaultMaxRetry = 3 //H

type ConsistentHashing struct {
	outbounds            map[string][]adapter.Outbound
	delays               map[string]uint16
	maxRetry             int
	maxAcceptableDelay   map[string]uint16
	mu                   sync.Mutex
	delayAcceptableRatio float64
	alive                map[string]string
}

func NewConsistentHashing(outbounds []adapter.Outbound, options option.BalancerOutboundOptions) *ConsistentHashing {
	cOutbounds := convertOutbounds(outbounds)
	maxRetry := options.MaxRetry //H
	if maxRetry <= 0 {           //H
		maxRetry = defaultMaxRetry //H
	} //H

	return &ConsistentHashing{
		outbounds:            cOutbounds,
		maxRetry:             maxRetry, //H
		delayAcceptableRatio: acceptableRatio(options),
	}
}

var _ Strategy = (*ConsistentHashing)(nil)

func (s *ConsistentHashing) Now() string {
	return ""
}
func (s *ConsistentHashing) UpdateOutboundsInfo(history map[string]*adapter.URLTestHistory) bool {
	_, minDelay := getMinDelay(s.outbounds, history)
	delayMap := getDelayMap(history)
	res := map[string]uint16{}
	for net, d := range minDelay {
		res[net] = getMaxAcceptableDelay(d, s.delayAcceptableRatio)
	}
	alive := aliveSet(s.outbounds, delayMap, res)
	s.mu.Lock()
	changed := aliveSetChanged(s.alive, alive) // not every update: interrupt_exist_connections would close all connections each time
	s.delays = delayMap
	s.maxAcceptableDelay = res
	s.alive = alive
	s.mu.Unlock()
	return changed
}
func (g *ConsistentHashing) Select(metadata adapter.InboundContext, net string, touch bool) adapter.Outbound {
	g.mu.Lock()
	defer g.mu.Unlock()
	if net != N.NetworkTCP && net != N.NetworkUDP {
		net = N.NetworkTCP
	}
	key := hashKey(getKey(&metadata)) //H
	buckets := int32(len(g.outbounds[net]))
	for i := 0; i < g.maxRetry; i, key = i+1, key+1 {
		idx := jumpHash(key, buckets)
		proxy := g.outbounds[net][idx]
		if g.Alive(proxy, net) {
			return proxy
		}
	}

	// when availability is poor, traverse the entire list to get the available nodes
	for _, proxy := range g.outbounds[net] {
		if g.Alive(proxy, net) {
			return proxy
		}
	}
	idx := jumpHash(key, buckets)
	return g.outbounds[net][fallbackIndex(g.outbounds[net], int(idx), g.delays)] //H: not a member at rest

}

func (s *ConsistentHashing) Alive(proxy adapter.Outbound, net string) bool {
	if delay, ok := s.delays[proxy.Tag()]; ok {
		return delay <= s.maxAcceptableDelay[net]
	}
	return false

}

// hashKey is the same for a key in every run: a random seed per balancer sent a site to another
// member on each reconnect.
func hashKey(key string) uint64 { //H
	hash := fnv.New64a()    //H
	hash.Write([]byte(key)) //H
	return hash.Sum64()     //H
} //H
