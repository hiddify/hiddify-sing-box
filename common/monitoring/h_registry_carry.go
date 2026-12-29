package monitoring

// What a hot reload keeps of an outbound that is still the same instance. The new registry has a
// new state for it, and a test that runs meanwhile holds the old one: what it writes goes through
// withCurrent, and what it wrote while the registry was built is taken by carryLate. Without both,
// a tentative miss could be copied after its test had cleared it, and stay for good.

// takeLocked takes what is known of the same instance from old; both are locked, or state is not
// shared yet. The marks of a queued or running test stay behind: they are of that test's state.
func (state *outboundState) takeLocked(old *outboundState) {
	state.history = old.history
	state.invalid = old.invalid
	state.from_cache = old.from_cache
	state.tentative = old.tentative
	state.confirmed = old.confirmed
	state.failureChecked = old.failureChecked
	state.testedAt = old.testedAt
	state.wayRetests = old.wayRetests
	state.answeredConn.Store(old.answeredConn.Load())
	state.failedSites.Store(old.failedSites.Load())
}

// carryLate takes the results written to the states of previous after registry had copied them.
func carryLate(previous, registry *monitoringRegistry) {
	for tag, state := range registry.outbounds {
		old, ok := previous.outbounds[tag]
		if !ok || old.outbound != state.outbound {
			continue
		}
		old.mu.Lock()
		state.mu.Lock()
		if state.tentative && !old.tentative || old.history.Time.After(state.history.Time) {
			state.takeLocked(old)
		}
		state.mu.Unlock()
		old.mu.Unlock()
	}
}

// withCurrent calls do with the registered state of the instance state is of, and again when a
// reload stored another registry meanwhile, so do must be repeatable. It reports false, without a
// call, when the instance is no longer registered.
func (m *OutboundMonitoring) withCurrent(state *outboundState, do func(current *outboundState)) bool {
	tag := state.outbound.Tag()
	for {
		registry := m.reg()
		current, ok := registry.outbounds[tag]
		if !ok || current.outbound != state.outbound {
			return false
		}
		do(current)
		if m.reg() == registry {
			return true
		}
	}
}
