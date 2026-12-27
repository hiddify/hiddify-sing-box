package monitoring

import "time"

// Reconnected is what an outbound that others go through (the Unblocker's WARP) tells once it carries
// traffic again, lost at about since. A test made meanwhile waited half a minute for it and then
// failed, or failed at once while the loss was not noticed yet, and stayed so until the next regular
// one. What failed since is tested again: the outbound itself, after which settle has what was measured
// through it tested; or, when no test of it failed, what goes through it. What answered, and what had
// failed before, is left to the regular tests: their results are not the loss's.
func (m *OutboundMonitoring) Reconnected(outboundTag string, since time.Time) {
	go func() {
		state := m.getState(outboundTag)
		if state == nil {
			return
		}
		if m.failedSince(state, time.Time{}) {
			_ = m.testNow(outboundTag, true, "connected again")
			return
		}
		m.testFailedDependents(outboundTag, since)
	}()
}

// testFailedDependents tests what goes through outboundTag and failed since, also through groups that
// use it and through other outbounds; as many at a time as testDependent does.
func (m *OutboundMonitoring) testFailedDependents(outboundTag string, since time.Time) {
	inUse := m.selections()
	reason := "failed while " + outboundTag + " was not connected"
	visited := map[string]bool{outboundTag: true}
	var running []string // their tests may still fail for the loss: looked at once they are done
	test := func(tag string) {
		if state := m.getState(tag); state != nil && m.failedSince(state, since) {
			m.testDependent(tag, inUse, reason)
		}
	}
	var walk func(tag string)
	walk = func(tag string) {
		state := m.getState(tag)
		if state == nil {
			return
		}
		for _, dependent := range state.dependenciesInverse {
			if visited[dependent] {
				continue
			}
			if _, isGroup := m.reg().groups[dependent]; isGroup {
				if !m.groupUses(dependent, tag) {
					continue // it may still use another one that leads here
				}
			} else if dependentState := m.getState(dependent); dependentState != nil && dependentState.runningTest() != nil {
				running = append(running, dependent)
			} else {
				test(dependent)
			}
			visited[dependent] = true
			walk(dependent)
		}
	}
	walk(outboundTag)
	for _, tag := range running {
		test(tag)
	}
}

// failedSince reports whether the outbound's last test, of this run, failed after since. A test of it
// that runs is waited for.
func (m *OutboundMonitoring) failedSince(state *outboundState, since time.Time) bool {
	if done := state.runningTest(); done != nil {
		select {
		case <-m.ctx.Done():
			return false
		case <-done:
		}
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return !state.from_cache && state.history.Delay >= TimeoutDelay && state.history.Time.After(since)
}

// runningTest is closed once the test that runs is done; nil when none runs.
func (s *outboundState) runningTest() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.testing {
		return nil
	}
	return s.testDone
}
