package balancer

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing-box/common/monitoring"
)

// defaultTolerance is the lowest-delay tolerance when the option is unset, as in the URL test
// group: a member must be faster by more than this many milliseconds to take the selection.
const defaultTolerance uint16 = 50

// defaultToleranceRatio is the lowest-delay tolerance_ratio when unset: a member must also be
// faster by more than this share of the selected member's delay, so a slow server is not left
// for a few milliseconds and a fast one is not left for a jitter of a tenth.
const defaultToleranceRatio = 0.1

// measuredDelay is a member's delay as measured, without the cache penalty, for the relative
// tolerance; a member without a result counts as timed out.
func measuredDelay(his *adapter.URLTestHistory) uint16 {
	if his == nil || his.Delay == 0 {
		return monitoring.TimeoutDelay
	}
	return his.Delay
}

// switchThreshold is how much faster another member must be than the selected one, with the
// measured delay currentDelay, to take the selection: the larger of the two tolerances.
func switchThreshold(currentDelay uint16, tolerance uint16, ratio float64) uint32 {
	relative := uint32(float64(currentDelay) * ratio)
	if relative > uint32(tolerance) {
		return relative
	}
	return uint32(tolerance)
}

// SelectedThreshold is how much faster another member must be than the selected one, with the
// result his, to take the selection: switchThreshold for a real ping, none for one cached from
// the previous run, which decides nothing. hiddify-core shows a spreading balancer's row by the
// same rule.
func SelectedThreshold(his *adapter.URLTestHistory, tolerance uint16, ratio float64) uint32 {
	if his != nil && his.IsFromCache {
		return 0
	}
	return switchThreshold(measuredDelay(his), tolerance, ratio)
}

// minStay is how long a member that took the selection with a real ping stays while it answers,
// whatever faster result comes in: the first cycle's results arrive one by one, fastest last as
// often as not, and the selection hopped four times in forty seconds, 439 ms to 170 to 112 to 41
// to 18. Now it hops once, to the best known when the stay is over. A pick from the cache does not
// stay: the first real ping that works takes it.
var minStay = 30 * time.Second // a variable for the tests, which switch at once

// Rank orders members by their results, as lowest-delay does: a real ping that works, then a
// cached one (its delay plus a penalty), then TimeoutDelay for none or a failed one.
func Rank(his *adapter.URLTestHistory) uint16 {
	return getModifiedDelay(his)
}

// memberDead says whether a member's last test failed. A member that has no result yet is
// not dead: its connections may be fine, and it is tested soon; nor one that failed in the
// previous run only. Nor is one whose test missed only
// its first mark (Tentative): an attempt may still answer, and on a slow network it does, so its
// connections are closed only when the test ends failed (hiddify-app #2637).
func memberDead(his *adapter.URLTestHistory) bool {
	return his != nil && his.Delay >= monitoring.TimeoutDelay && !his.Tentative && !his.IsFromCache
}

// memberGroup is the interrupt group of the member's connections, so a member that dies closes
// its own connections and no other member's.
func (s *Balancer) memberGroup(tag string) *interrupt.Group {
	if group, loaded := s.members[tag]; loaded {
		return group
	}
	return s.interruptGroup
}

// CarriesConnections reports whether connections of the group are open through its member tag:
// they are closed when it is found down, so monitoring tests it a second time first.
func (s *Balancer) CarriesConnections(tag string) bool {
	group, loaded := s.members[tag]
	return loaded && group.Len() > 0
}

// anyWorks reports whether a member has a result of this run that worked.
func anyWorks(history map[string]*adapter.URLTestHistory) bool {
	for _, his := range history {
		if his != nil && !his.IsFromCache && his.Delay > 0 && his.Delay < monitoring.TimeoutDelay {
			return true
		}
	}
	return false
}

// update gives the strategy the new results, closes the connections of the members that
// died since the last update, and tells monitoring when the selection moved.
//
// A member's connections are closed only when the member does not work, never because another one
// is better. Until v6.1.1 they were also closed once, 30 seconds after start, on every member that
// the first tests had left: the downloads and calls started in the first seconds were cut on
// servers that carried them well. What that was for, connections left on a first choice (of the
// cache, or the first member) that is dead, is found by its test (see monitoring/h_carrying.go).
func (s *Balancer) update(history map[string]*adapter.URLTestHistory) {
	history = scored(history, s.options.JitterWeight, s.options.TransferWeight) // jitter and transfer check, see h_score.go
	used := s.withoutAside(history)                                             // the strategy's: a member set aside fails, see h_set_aside.go
	s.results.Store(&memberResults{all: history, used: used})
	changed := false
	var cycleRunning bool
	var cycleStart time.Time
	if s.monitor != nil {
		cycleRunning, cycleStart = s.monitor.PeriodicCycleRunning(), s.monitor.CycleStartedAt()
	}
	if !holdsDuringCycle(cycleRunning, cycleStart, s.strategyFn, used) { // see h_cycle_hold.go
		changed = s.strategyFn.UpdateOutboundsInfo(used)
	}
	works := anyWorks(history)
	for tag, group := range s.members {
		his := history[tag]
		if s.monitor != nil && group.Len() > 0 {
			if his == nil { // at rest, but its connections go on: its result still counts
				his = s.monitor.MemberResult(s.Tag(), tag)
			}
			if works && (his == nil || his.IsFromCache || his.Delay == 0) {
				s.monitor.TestCarrying(tag) // another works; whether this one does is not known
			}
		}
		dead := memberDead(his)
		if dead && !s.dead[tag] {
			s.logger.Info("member ", tag, " is down, closing its connections")
			group.Interrupt(s.interruptExternalConnections)
		}
		s.dead[tag] = dead
	}
	if changed && s.monitor != nil && signalsSelection(s.Strategy()) {
		s.monitor.SignalChange(s.Tag()) //H: what follows the group learns the new member at once
	}
}

// signalsSelection reports a strategy whose change of members is worth telling monitoring: one
// that sends every connection through one member (lowest-delay), so the groups and the chain hop
// that follow it now use another. A strategy that spreads connections (round robin, the hashing
// strategies, the pool) changes the members it may use with almost every result while a cycle
// runs, and each telling tested its parents (the Extra Security hop) and its next pick again:
// with a large free subscription, dozens of extra tests a minute, and pings that changed every
// few seconds. Their connections move to the next member anyway.
func signalsSelection(strategy string) bool {
	return strategy == StrategyLowestDelay
}

// SendsThroughOne reports whether the group sends every connection through one member at a time:
// lowest-delay, or a pool of one slot (the first member that works, until it fails). The app then
// shows that member as the one in use; other strategies spread connections over several.
func (s *Balancer) SendsThroughOne() bool {
	return s.options.Strategy == StrategyLowestDelay || (s.options.Strategy == StrategyPool && s.options.Pool == 1)
}
