package balancer

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common"
	N "github.com/sagernet/sing/common/network"
)

// spreader is a strategy that sends connections to several members at a time.
type spreader interface {
	// using returns the members the TCP connections go to now.
	using() []string
}

// SpreadsOver returns the members the group's connections go to now, or none when they all go
// through one, the one Now names. What must hold for each connection of the group, as carrying IPv6,
// has to hold for all of these: the Now of a spreading strategy is only one of them.
func (s *Balancer) SpreadsOver() []string {
	if s.SendsThroughOne() {
		return nil
	}
	if spreading, isSpreader := s.strategyFn.(spreader); isSpreader {
		return spreading.using()
	}
	return nil
}

func (p *Pool) using() []string {
	p.access.Lock()
	defer p.access.Unlock()
	var tags []string
	for _, tag := range p.slots[N.NetworkTCP] {
		if tag != "" && p.alive(tag) {
			tags = append(tags, tag)
		}
	}
	return tags
}

func (s *RoundRobin) using() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var tags []string
	for i, member := range s.sortedOutbounds[N.NetworkTCP] {
		if i <= s.maxAcceptableIndex[N.NetworkTCP] {
			tags = append(tags, member.Tag())
		}
	}
	return tags
}

func (s *ConsistentHashing) using() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return aliveTags(s.outbounds[N.NetworkTCP], s.Alive)
}

func (s *StickySession) using() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return aliveTags(s.outbounds[N.NetworkTCP], s.Alive)
}

func aliveTags(members []adapter.Outbound, alive func(adapter.Outbound, string) bool) []string {
	var tags []string
	for _, member := range members {
		if alive(member, N.NetworkTCP) {
			tags = append(tags, member.Tag())
		}
	}
	return tags
}

const (
	// defaultSiteRetryAfter is site_retry_after when unset: what a site was refused at one
	// server's exit seldom changes sooner.
	defaultSiteRetryAfter = 10 * time.Minute
	// siteMembersTried is how many members a site is tried through. One that fails through all of
	// these is down itself, or reached by none: it keeps its own member.
	siteMembersTried = 3
)

// siteFails says whether the last site_failures connections to site through member all failed.
func (s *Balancer) siteFails(member adapter.Outbound, site string) bool {
	retryAfter := s.options.SiteRetryAfter.Build()
	if retryAfter <= 0 {
		retryAfter = defaultSiteRetryAfter
	}
	return s.monitor.SiteFails(member.Tag(), site, s.options.SiteFailures, retryAfter)
}

// siteDown says whether site fails through so many members that it is not theirs to carry.
func (s *Balancer) siteDown(site string) bool {
	if s.options.SiteFailures <= 0 || s.monitor == nil {
		return false
	}
	failed := 0
	for _, member := range s.availbleOutbounds {
		if s.siteFails(member, site) {
			failed++
		}
	}
	return failed >= siteMembersTried
}

// siteMember is the member for a connection of the router: selected, unless the last
// site_failures connections to its site all failed through that one; then the best other member the
// site did not fail through. Every strategy sends a site to the same member again while that member
// answers its tests, so a site that one server does not reach never opened, however often the app
// tried (hiddify-app #3052).
func (s *Balancer) siteMember(selected adapter.Outbound, metadata *adapter.InboundContext) adapter.Outbound {
	if s.options.SiteFailures <= 0 || s.monitor == nil || selected.Type() == C.TypeDirect {
		return selected
	}
	site := adapter.ObservedSite(metadata)
	if !s.siteFails(selected, site) || s.siteDown(site) {
		return selected
	}
	results := s.results.Load()
	if results == nil {
		return selected
	}
	network := N.NetworkName(metadata.Network)
	other := selected
	var otherDelay uint16
	for _, member := range s.availbleOutbounds {
		his := results.used[member.Tag()]
		if !answers(his) || !common.Contains(member.Network(), network) || s.siteFails(member, site) {
			continue
		}
		if other == selected || his.Delay < otherDelay {
			other, otherDelay = member, his.Delay
		}
	}
	if other != selected {
		s.logger.Info(site, " fails through ", selected.Tag(), ": trying ", other.Tag())
	}
	return other
}
