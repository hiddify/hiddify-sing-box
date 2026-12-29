package balancer

import (
	N "github.com/sagernet/sing/common/network"
)

// InUse returns the tags of the members that carry the group's TCP connections now: the one member
// of a group that sends every connection through one (SendsThroughOne), and the working slots of a
// pool. It is empty for a strategy that chooses among all its members for each connection (round
// robin, the hashing strategies), where no member is in use more than another, and for a pool none
// of whose slots works.
func (s *Balancer) InUse() []string {
	if s.SendsThroughOne() {
		if tag := s.Now(); tag != "" {
			return []string{tag}
		}
		return nil
	}
	if pool, isPool := s.strategyFn.(*Pool); isPool {
		return pool.working(N.NetworkTCP)
	}
	return nil
}

// working returns the members of the slots of network that answer, in slot order.
func (p *Pool) working(network string) []string {
	p.access.Lock()
	defer p.access.Unlock()
	var tags []string
	for _, tag := range p.slots[network] {
		if tag != "" && p.alive(tag) {
			tags = append(tags, tag)
		}
	}
	return tags
}
