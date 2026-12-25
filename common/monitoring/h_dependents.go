package monitoring

// The outbounds that dial through one that changed, or that works again, are tested again. Behind a
// hop (the Unblocker's WARP) that is the whole profile. Each of them was a test that was asked for,
// which no worker holds back, also when it rested: with 26,000 proxies as many tests ran at once when
// the hop connected, in 9 GB of memory, and Android ended the app (hiddify-app#3085). Now only the
// ones in use are tested at once; the workers test the others, as many at a time as a cycle does, and
// one at rest is tested when keep top takes it out of rest.

// testDependents tests again what goes through outboundTag, also through groups and other outbounds.
func (m *OutboundMonitoring) testDependents(outboundTag string) {
	inUse := m.selections()
	visited := map[string]bool{outboundTag: true}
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
			visited[dependent] = true
			if _, isGroup := m.reg().groups[dependent]; !isGroup {
				m.testDependent(dependent, inUse, "goes through what changed")
			}
			walk(dependent)
		}
	}
	walk(outboundTag)
}

// testDependent tests one of them: at once when it is in use, that is a group's selection leads to it
// (inUse), or no group has it, so that no other can be used in its place (the Extra Security hop).
func (m *OutboundMonitoring) testDependent(tag string, inUse map[string]struct{}, reason string) {
	state := m.getState(tag)
	if state == nil {
		return
	}
	_, selected := inUse[tag]
	if selected || len(state.groupTags) <= 1 { // the catch-all group has every outbound
		m.testNow(tag, true, reason)
		return
	}
	if m.parked(tag, state) && !m.carriesConnections(tag) {
		return
	}
	m.enqueueTask(&testTask{outboundTag: tag, cycleID: max(m.cycleSeq.Load(), 1), reason: reason})
}

// selections are the outbounds that the groups' selections lead to.
func (m *OutboundMonitoring) selections() map[string]struct{} {
	selected := make(map[string]struct{})
	for groupTag := range m.reg().groups {
		if tag := m.selectedOf(groupTag); tag != "" {
			selected[tag] = struct{}{}
		}
	}
	return selected
}
