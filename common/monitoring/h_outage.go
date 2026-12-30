package monitoring

import (
	"slices"
	"sync"
	"sync/atomic"
	"time"

	C "github.com/sagernet/sing-box/constant"
)

// An outage: the last test of every proxy failed. Mostly it is the internet that is gone, and the
// interface stays: the modem lost its line, and nothing tells when it is back. A failed outbound waits
// for its cycle, minutes away. Meanwhile the groups stay on the member that happened to fail last, as no
// other answers, and no connection fails over, for the same reason. When that member was one that does
// not work, nothing went through while the others were fine, until the user connected again
// (hiddify-app #3145).
//
// So during an outage a few outbounds are tested after outageWaits, others each time, the ones that
// answered fastest before going first. A connection answered through an outbound has that one
// tested too. The first test that answers ends the outage: every one that failed is tested again at once.
// Nothing is tested while the device sleeps, has no network (its return tests all, see NetworkChanged),
// or is not used.

// outageProbes is how many outbounds are tested at a time.
const outageProbes = 5

// outageWaits are the waits before the tests of an outage; the last one repeats.
var outageWaits = []time.Duration{5 * time.Second, 10 * time.Second, 15 * time.Second, 20 * time.Second, 30 * time.Second}

type outageState struct {
	on     atomic.Bool // written with access held
	access sync.Mutex
	timer  *time.Timer // nil when no probe is due
	probes int         // made in this outage
}

func outageWait(probes int) time.Duration {
	return outageWaits[min(probes, len(outageWaits)-1)]
}

// isProxy says whether state is of an outbound whose test tells of an outage: neither a group, which has
// its members' results, nor direct, which may answer where no proxy does.
func (m *OutboundMonitoring) isProxy(tag string, state *outboundState) bool {
	_, isGroup := m.reg().groups[tag]
	return !isGroup && state.outbound.Type() != C.TypeDirect
}

// allFailed reports whether every proxy in use was tested in this run and failed, and none waits for a
// result that is on its way.
func (m *OutboundMonitoring) allFailed() bool {
	any := false
	for tag, state := range m.reg().outbounds {
		if !m.isProxy(tag, state) || m.Parked(tag) {
			continue
		}
		state.mu.Lock()
		failed := !state.from_cache && !state.tentative && !state.queued && !state.priorityQueued && state.history.Delay >= TimeoutDelay
		state.mu.Unlock()
		if !failed {
			return false
		}
		any = true
	}
	return any
}

// outageNoted is told of each result of a test, once it is stored.
func (m *OutboundMonitoring) outageNoted(tag string, state *outboundState, err error) {
	if !m.isProxy(tag, state) {
		return
	}
	o := &m.outage
	if err != nil {
		if o.on.Load() || !m.allFailed() {
			return
		}
		o.access.Lock()
		defer o.access.Unlock()
		if o.on.Load() || m.ctx.Err() != nil {
			return
		}
		o.on.Store(true)
		o.probes = 0
		o.timer = time.AfterFunc(outageWait(0), m.outageProbe)
		m.logger.Info("MONITORING no proxy works: a few are tested again in ", outageWait(0))
		return
	}
	if !o.on.Load() || !m.outageStop() {
		return
	}
	m.logger.Info("MONITORING ", tag, " works again: testing every one that failed")
	m.siteFailures.clear() // they failed for want of internet
	state.mu.Lock()
	state.invalid = true // with it the cycle has one that answers, and does not go through every test URL
	state.mu.Unlock()
	m.periodicCycle.Store(false) // the groups take the results as they come
	if !m.startCycleOnce() {
		m.cycleAgain.Store(true)
	}
}

// outageStop ends the outage; false when there was none.
func (m *OutboundMonitoring) outageStop() bool {
	o := &m.outage
	o.access.Lock()
	defer o.access.Unlock()
	if o.timer != nil {
		o.timer.Stop()
		o.timer = nil
	}
	return o.on.Swap(false)
}

// outageProbe tests the next few.
func (m *OutboundMonitoring) outageProbe() {
	o := &m.outage
	o.access.Lock()
	defer o.access.Unlock()
	o.timer = nil
	if !o.on.Load() {
		return
	}
	if m.ctx.Err() != nil || m.keepTopResting() {
		// the wake tests every outbound; after an idle time the next failed connection starts over
		m.retestAsleep()
		o.on.Store(false)
		return
	}
	type failed struct {
		tag  string
		good uint16
	}
	var proxies []failed
	registry := m.reg()
	for _, tag := range registry.order {
		state := registry.outbounds[tag]
		if state == nil || !m.isProxy(tag, state) || m.Parked(tag) {
			continue
		}
		state.mu.Lock()
		proxies = append(proxies, failed{tag, state.history.LastGood})
		state.mu.Unlock()
	}
	slices.SortStableFunc(proxies, func(a, b failed) int {
		if (a.good == 0) != (b.good == 0) { // never answered: last
			return int(b.good) - int(a.good)
		}
		return int(a.good) - int(b.good)
	})
	for i := range min(outageProbes, len(proxies)) {
		m.enqueueTask(&testTask{
			outboundTag: proxies[(o.probes*outageProbes+i)%len(proxies)].tag,
			cycleID:     m.cycleSeq.Load(),
			priority:    true,
			reason:      "no proxy works",
		})
	}
	o.probes++
	o.timer = time.AfterFunc(outageWait(o.probes), m.outageProbe)
}

// outageAnswered is told that a connection through the outbound was answered: in an outage it is tested,
// unless it just was (its connections may work and the test URL not).
func (m *OutboundMonitoring) outageAnswered(tag string) {
	o := &m.outage
	if !o.on.Load() {
		return
	}
	state := m.getState(tag)
	if state == nil || !m.isProxy(tag, state) {
		return
	}
	o.access.Lock()
	wait := outageWait(o.probes)
	o.access.Unlock()
	state.mu.Lock()
	recent := time.Since(state.testedAt) < wait
	state.mu.Unlock()
	if recent {
		return
	}
	m.enqueueTask(&testTask{outboundTag: tag, cycleID: m.cycleSeq.Load(), priority: true, reason: "a connection through it was answered, and no proxy works"})
}
