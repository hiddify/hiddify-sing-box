package monitoring

import "time"

// The way of an outbound: the ones it dials through, such as the Unblocker's WARP under every server of
// the profile. Its own test decides what the app says of it, and that test is one ping, which gets lost
// as any other: the first one after a phone slept, for one. It then stayed failed until its next cycle,
// 10 minutes with the app's default, while the servers behind it answered their tests and carried every
// connection, all through it: the app said that the Unblocker did not connect, beside a good ping
// (hiddify-app#3152). An answer that came through it says that it works, so one marked failed is tested
// again then. Its test decides still: what it carries may have gone another way meanwhile.
//
// Such a test waits for retest_gap as one for failed connections does. One that fails again, as when the
// test URL is blocked for the hop alone, is not made every retest_gap for as long as connections are
// answered: the wait doubles each time.

// maxWayRetests bounds the doubling: 16 times retest_gap, 8 minutes by default, is about a cycle.
const maxWayRetests = 4

// wayAnswered is told that what goes through state's outbound was answered, by its test or by a connection.
func (m *OutboundMonitoring) wayAnswered(state *outboundState) {
	if len(state.dependencies) == 0 {
		return
	}
	tag := state.outbound.Tag()
	if _, isGroup := m.reg().groups[tag]; isGroup {
		return // its dependencies are its members
	}
	for _, dependency := range state.dependencies {
		wayTag := m.selectedOf(dependency)
		way := m.getState(wayTag)
		if way == nil || way == state || !m.isProxy(wayTag, way) || m.Parked(wayTag) {
			continue
		}
		way.mu.Lock()
		failed := !way.from_cache && !way.tentative && way.history.Delay >= TimeoutDelay
		failedAt := way.history.Time
		waits := way.wayRetests > 0 && time.Since(way.testedAt) < m.retestGap<<way.wayRetests
		way.mu.Unlock()
		if !failed || waits {
			continue
		}
		m.afterGap(way, false, func(due bool) {
			if !due {
				return
			}
			way.mu.Lock()
			way.wayRetests = min(way.wayRetests+1, maxWayRetests)
			way.mu.Unlock()
			m.enqueueTask(&testTask{
				outboundTag: wayTag,
				cycleID:     m.cycleSeq.Load(),
				priority:    true,
				reason:      "it failed its test, but " + tag + " was answered through it",
				workedSince: failedAt,
			})
		})
	}
}

// nothingInItsPlace reports whether what goes through tag has no other outbound to use when it fails: a hop
// in no group, or the one that a selection's way leads to now. A lost ping says as much against it as
// against a server that carries connections (asksAgain), whose balancer at least has others.
func (m *OutboundMonitoring) nothingInItsPlace(tag string, state *outboundState) bool {
	if !m.isProxy(tag, state) {
		return false
	}
	if len(state.groupTags) <= 1 { // the catch-all group has every outbound
		return true
	}
	for selected := range m.selections() {
		for range 8 { // a hop may have a hop
			selectedState := m.getState(selected)
			if selectedState == nil || len(selectedState.dependencies) == 0 {
				break
			}
			if selected = m.selectedOf(selectedState.dependencies[0]); selected == tag {
				return true
			}
		}
	}
	return false
}
