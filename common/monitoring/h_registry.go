package monitoring

import (
	"errors"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// monitoringRegistry is the set of monitored outbounds and groups. It is never modified once
// stored: Reload builds a new one, so readers need no lock.
type monitoringRegistry struct {
	outbounds map[string]*outboundState
	order     []string // the tags of outbounds, in the order of the config: endpoints after outbounds
	groups    map[string]*groupState
}

func newMonitoringRegistry() *monitoringRegistry {
	return &monitoringRegistry{
		outbounds: make(map[string]*outboundState),
		groups:    make(map[string]*groupState),
	}
}

func (m *OutboundMonitoring) reg() *monitoringRegistry {
	return m.registry.Load()
}

// buildRegistry reads the current outbounds, endpoints and groups. An outbound that is still the
// same instance keeps its test history from previous; one replaced by a hot reload keeps its
// last result as a cached one, due for a test, the way a result loaded at start is: the groups
// can still fall back on it, the cycle tests it before the untested, and the app shows it as
// waiting until the new instance has answered. A group that still exists keeps its observer, so
// subscribers keep receiving its events.
func (m *OutboundMonitoring) buildRegistry(previous *monitoringRegistry) (*monitoringRegistry, error) {
	registry := newMonitoringRegistry()
	add := func(outbound adapter.Outbound) {
		state := &outboundState{groupTags: []string{}, invalid: true, outbound: outbound, dependencies: outbound.Dependencies()}
		if old, ok := previous.outbounds[outbound.Tag()]; ok {
			old.mu.Lock()
			state.lastURL = old.lastURL
			if old.outbound == outbound {
				state.takeLocked(old)
			} else {
				state.history = old.history
				if old.tentative { // a miss of the old instance says nothing of the new one
					state.history = old.confirmed
					state.history.IsFromCache = false
				}
				state.from_cache = state.history.Delay != 0
				state.history.IpInfoFromCache = state.history.IpInfo != nil
				state.history.Transfer = nil                                            // the transfer check went through the old instance
				state.history.ServerIpInfoFromCache = state.history.ServerIpInfo != nil // its server may be another
				state.history.TransferTime = 0
				state.history.TransferAt = time.Time{}
			}
			old.mu.Unlock()
		} else if _, isGroup := outbound.(adapter.OutboundGroup); !isGroup {
			if result, remembered := m.remembered.get(outbound.Tag()); remembered { // a profile used before
				state.history, state.from_cache = result, true
			}
		}
		state.fillRegionFromName(outbound.Tag())
		if _, exists := registry.outbounds[outbound.Tag()]; !exists {
			registry.order = append(registry.order, outbound.Tag())
		}
		registry.outbounds[outbound.Tag()] = state
	}
	for _, outbound := range m.outboundManager.Outbounds() {
		add(outbound)
	}
	for _, endpoint := range m.endpointManager.Endpoints() {
		add(endpoint)
	}
	for tag, state := range registry.outbounds {
		for _, dependency := range state.dependencies {
			if dependencyState, ok := registry.outbounds[dependency]; ok {
				dependencyState.dependenciesInverse = append(dependencyState.dependenciesInverse, tag)
			}
		}
	}

	all := m.registryGroup(registry, previous, "")
	for tag, state := range registry.outbounds {
		all.outbounds[tag] = struct{}{}
		state.groupTags = append(state.groupTags, "")
	}
	for _, outbound := range m.outboundManager.Outbounds() {
		group, isGroup := outbound.(adapter.OutboundGroup)
		if !isGroup {
			continue
		}
		groupTag := group.Tag()
		grp := m.registryGroup(registry, previous, groupTag)
		for _, tag := range group.All() {
			state, exists := registry.outbounds[tag]
			if !exists {
				return nil, errors.New("outbound monitoring: outbound not found: " + tag + " in group " + groupTag)
			}
			grp.outbounds[tag] = struct{}{}
			state.groupTags = append(state.groupTags, groupTag)
		}
	}
	return registry, nil
}

func (m *OutboundMonitoring) registryGroup(registry, previous *monitoringRegistry, tag string) *groupState {
	if grp, ok := registry.groups[tag]; ok {
		return grp
	}
	grp := &groupState{tag: tag, outbounds: make(map[string]struct{})}
	if old, ok := previous.groups[tag]; ok {
		grp.observer = old.observer
		grp.notifyCh = old.notifyCh
		grp.bestDelay = old.bestDelay
	} else if early, ok := m.earlyObservers[tag]; ok {
		grp.observer = early // those who subscribed before the group was registered are its subscribers
		grp.notifyCh = make(chan struct{}, 1)
		delete(m.earlyObservers, tag)
	} else {
		grp.observer = NewBroadcaster[GroupEvent](m.ctx)
		grp.notifyCh = make(chan struct{}, 1)
	}
	registry.groups[tag] = grp
	return grp
}

// earlyObserver is the observer of a group the monitoring does not know yet; reloadAccess is held.
//
// A group added by a hot reload under a new tag starts, with its worker, when it is created, and
// the monitoring is reloaded after every outbound of the new config exists. The worker's
// subscription found no such group and failed, so the worker ended: a balancer added that way
// never followed a URL test and stayed on the member it had started on. The subscription is now
// kept under the group's tag, and the registry takes it over when it registers the group.
func (m *OutboundMonitoring) earlyObserver(tag string) *Broadcaster[GroupEvent] {
	if early, ok := m.earlyObservers[tag]; ok {
		return early
	}
	if m.earlyObservers == nil {
		m.earlyObservers = make(map[string]*Broadcaster[GroupEvent])
	}
	early := NewBroadcaster[GroupEvent](m.ctx)
	m.earlyObservers[tag] = early
	return early
}

// Reload re-reads the outbounds and endpoints after they were replaced at runtime (hot reload).
// New and replaced outbounds are tested; groups that no longer exist close their subscriptions.
func (m *OutboundMonitoring) Reload() error {
	m.reloadAccess.Lock()
	defer m.reloadAccess.Unlock()
	previous := m.reg()
	registry, err := m.buildRegistry(previous)
	if err != nil {
		return err
	}
	m.registry.Store(registry)
	carryLate(previous, registry)
	m.rememberRemoved(previous, registry)
	m.keepTopReload(registry) // before the changed ones are tested: the ones that rest are not
	if m.started {
		for tag, grp := range registry.groups {
			if _, existed := previous.groups[tag]; !existed {
				m.schedulerWG.Add(1)
				go m.groupNotifierLoop(grp)
			}
		}
	}
	for tag, grp := range previous.groups {
		if _, kept := registry.groups[tag]; !kept && grp.observer != nil {
			grp.observer.Close()
		}
	}
	m.logger.Info("reloaded ", len(registry.outbounds), " outbounds and ", len(registry.groups), " groups for monitoring")
	if m.started {
		m.emitAllGroupEvents(registry)
		m.testChanged(previous, registry)
	}
	return nil
}

// testChanged queues a test of every outbound the reload created or replaced, and of nothing
// else: the others keep their result until their regular time. A whole cycle here used to test
// every outbound whose result was older than the interval, which after a profile update was all
// of them, and the changed ones waited behind them, or for the next tick when a cycle was
// already running. They are tested in the order of a cycle: after a change of profile they are all
// of its outbounds. Before the first cycle there is nothing to do: it tests everything.
func (m *OutboundMonitoring) testChanged(previous, registry *monitoringRegistry) {
	cycleID := m.cycleSeq.Load()
	if cycleID == 0 {
		return
	}
	var tags []string
	results := make(map[string]*topPing)
	for _, tag := range registry.order {
		state := registry.outbounds[tag]
		if _, isGroup := registry.groups[tag]; isGroup {
			continue
		}
		if old, ok := previous.outbounds[tag]; ok && old.outbound == state.outbound {
			continue
		}
		if m.parked(tag, state) { // tested when it is taken out of rest
			continue
		}
		state.mu.Lock()
		results[tag] = lastPing(&state.history)
		state.mu.Unlock()
		tags = append(tags, tag)
	}
	for _, tag := range testOrder(tags, results) {
		m.enqueueTask(&testTask{outboundTag: tag, cycleID: cycleID, reason: "replaced by a reload"})
	}
}
