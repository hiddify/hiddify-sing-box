package monitoring

import "github.com/sagernet/sing-box/adapter"

// A balancer closes the connections of a member in one case only: the member does not work. So a
// member with open connections is always known to work or not, also one the balancer no longer
// chooses, and one that keep top put to rest: it is tested in every cycle (collectCycleTargets), at
// once when it has no result of this run (TestCarrying), and its result reaches the balancer
// (MemberResult), which sees no other member at rest.

// connectionCarrier is a group that knows which of its members carry its connections: a balancer.
type connectionCarrier interface {
	CarriesConnections(tag string) bool
}

// carriesConnections reports whether a group has connections open through tag.
func (m *OutboundMonitoring) carriesConnections(tag string) bool {
	reg := m.reg()
	for groupTag := range reg.groups {
		group, loaded := reg.outbounds[groupTag]
		if !loaded {
			continue
		}
		if carrier, isCarrier := group.outbound.(connectionCarrier); isCarrier && carrier.CarriesConnections(tag) {
			return true
		}
	}
	return false
}

// MemberResult is the result of a group's member as OutboundsHistory gives it, also of one at rest.
func (m *OutboundMonitoring) MemberResult(groupTag, tag string) *adapter.URLTestHistory {
	return m.confirmed(groupTag, tag, m.getUrlTest(tag))
}

// TestCarrying tests tag, which carries connections and has no result of this run, now; not when a
// test of it is queued or running.
func (m *OutboundMonitoring) TestCarrying(tag string) {
	state := m.getState(tag)
	if state == nil {
		return
	}
	if _, isGroup := m.reg().groups[tag]; isGroup {
		return // its members are tested
	}
	state.mu.Lock()
	pending := state.testing || state.queued || state.priorityQueued
	state.mu.Unlock()
	if pending {
		return
	}
	m.enqueueTask(&testTask{outboundTag: tag, cycleID: m.cycleSeq.Load(), priority: true, reason: "carries connections and has no result of this run"})
}
