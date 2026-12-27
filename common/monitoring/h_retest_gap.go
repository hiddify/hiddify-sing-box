package monitoring

import "time"

// retest_gap: the connections that fail through an outbound have it tested, and they fail many at a
// time: each one asked for a ping as soon as the last ping was over, so a server with a few failing
// sites was pinged without a pause. Now a test that failed connections ask for starts at least
// retest_gap after the last test of the outbound ended, and one asked for sooner waits. One waits at a
// time: a test with the sites that failed takes the place of a ping, which says less. A connection
// answered through the outbound meanwhile, or another network, ends the wait without a test, and so
// does, for a ping, a test made for another reason. Until its test is over the outbound keeps its
// result.
//
// What the user asks for, the regular cycles, and what changed (a selection, a hop that connected, the
// network) do not wait: they are not asked for again and again.

const defaultRetestGap = 30 * time.Second

// waitingTest is a test that waits for retest_gap to pass.
type waitingTest struct {
	timer *time.Timer
	sites bool // a test with the sites that failed, not only a ping
	run   func(due bool)
}

// gapLocked is how long a test asked for by failed connections has to wait; state.mu is held.
func (m *OutboundMonitoring) gapLocked(state *outboundState) time.Duration {
	if state.testing || state.priorityQueued {
		return m.retestGap
	}
	return m.retestGap - time.Since(state.testedAt)
}

// afterGap calls run(true) once retest_gap has passed since the last test of state, which may be now,
// or run(false) when the test is not needed any more. It reports false, without a call, when the test
// that waits already, or for a ping the one that runs, tells as much.
func (m *OutboundMonitoring) afterGap(state *outboundState, sites bool, run func(due bool)) bool {
	state.mu.Lock()
	if waiting := state.waiting; waiting != nil {
		if waiting.sites || !sites {
			state.mu.Unlock()
			return false
		}
		replaced := waiting.run
		waiting.sites, waiting.run = true, run
		state.mu.Unlock()
		replaced(false)
		return true
	}
	if !sites && (state.testing || state.priorityQueued) {
		state.mu.Unlock()
		return false
	}
	wait := m.gapLocked(state)
	if wait <= 0 {
		state.testedAt = time.Now()
		state.mu.Unlock()
		run(true)
		return true
	}
	waiting := &waitingTest{sites: sites, run: run}
	state.waiting = waiting
	waiting.timer = time.AfterFunc(wait, func() { m.gapPassed(state, waiting) })
	state.mu.Unlock()
	m.logger.Debug("MONITORING ", state.outbound.Tag(), ": connections through it failed, tested again in ", wait.Round(time.Second))
	return true
}

func (m *OutboundMonitoring) gapPassed(state *outboundState, waiting *waitingTest) {
	state.mu.Lock()
	if state.waiting != waiting {
		state.mu.Unlock()
		return
	}
	left := m.gapLocked(state)
	if left > 0 && waiting.sites { // tested meanwhile, without the sites
		waiting.timer.Reset(left)
		state.mu.Unlock()
		return
	}
	state.waiting = nil
	if left <= 0 {
		state.testedAt = time.Now()
	}
	run := waiting.run
	state.mu.Unlock()
	run(left <= 0)
}

// dropWaiting ends the wait for a test: what failed connections said of the outbound no longer holds.
func (state *outboundState) dropWaiting() {
	state.mu.Lock()
	waiting := state.waiting
	state.waiting = nil
	state.mu.Unlock()
	if waiting != nil {
		waiting.timer.Stop()
		waiting.run(false)
	}
}

// testEnded notes the end of a test, from which retest_gap counts.
func (state *outboundState) testEnded() {
	state.mu.Lock()
	state.testedAt = time.Now()
	state.mu.Unlock()
}
