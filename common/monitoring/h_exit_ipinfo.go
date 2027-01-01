package monitoring

import (
	"context"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing/service/pause"
)

// ipLookupSlots is how many exit IP lookups run at once. Each is a handshake through a proxy;
// the URL tests already open up to workers of them, and a burst of handshakes is what a
// filtering network notices first.
const ipLookupSlots = 4

// learnIpInfo looks up, apart from the test that just answered, the IP info (country,
// organisation) of the exit of the outbound tagged tag, when due (no IP info yet, or only the
// cache's), then the IP info of its server (learnServerIpInfo).
//
// The lookup ran inside the test, after the URL test answered: the delay was already shown
// (interim), but the test's worker and its result (settle, the group's next pick, the cycle's
// end, keep top's stage) waited for a lookup that can take as long as the test again. On a long
// list, the proxies behind it waited in the queue.
//
// One lookup per outbound at a time: a test that answers while one runs starts none. A lookup
// that fails leaves the IP info as it was, still due, and the next working test looks it up.
//
// hold is the test's hold of the outbound (adapter.AcquireOutbound), which learnIpInfo takes
// over and lets go: a lazy outbound stays for the lookup as one use with the test, not a second,
// and is not let go between them, so the lookup never creates it again. Only a lookup that has to
// wait for a slot lets it go, see ipLookupQueue.
func (m *OutboundMonitoring) learnIpInfo(tag string, out *outboundState, due bool, hold func()) {
	q := &m.ipWaiting
	if m.pause != nil && m.pause.IsDevicePaused() {
		hold()
		return
	}
	q.access.Lock()
	if q.asleep || m.ctx.Err() != nil {
		q.access.Unlock()
		hold()
		return
	}
	if q.awake == nil {
		q.awake, q.cancel = context.WithCancel(m.ctx)
	}
	ctx := q.awake
	if !due {
		q.access.Unlock()
		m.learnServerIpInfo(ctx, tag, out, nil)
		hold()
		return
	}
	lookup := ipLookup{ctx, tag, out}
	_, running := m.ipLookingUp.LoadOrStore(out.outbound, ctx)
	queued := !running && q.add(m.ipLookups, lookup)
	q.access.Unlock()
	if running || queued {
		hold()
		return
	}
	go m.runIpLookup(lookup, hold)
}

// A wake can arrive before cancelled dials release their slots. Drop the queue
// on sleep and let later tests use a fresh context even while those dials unwind.
func (m *OutboundMonitoring) ipLookupsFollowPause(scope *adapter.Scope) {
	if m.pause == nil {
		return
	}
	element := m.pause.RegisterCallback(func(event int) {
		if event != pause.EventDevicePaused && event != pause.EventDeviceWake {
			return
		}
		q := &m.ipWaiting
		q.access.Lock()
		q.asleep = event == pause.EventDevicePaused
		if !q.asleep {
			q.access.Unlock()
			return
		}
		cancel := q.cancel
		q.awake, q.cancel, q.waiting = nil, nil, nil
		m.ipLookingUp.Clear()
		q.access.Unlock()
		if cancel != nil {
			cancel()
		}
	})
	scope.Add(func() error {
		m.pause.UnregisterCallback(element)
		return nil
	})
}

// ipLookup is an exit IP lookup to run.
type ipLookup struct {
	ctx context.Context
	tag string
	out *outboundState
}

// ipLookupQueue is the lookups that wait for a slot, oldest first. They wait as entries here, with
// no goroutine and no hold of their outbound: a list of a thousand servers is tested much faster
// than it is looked up, and with every waiting one held, their connections stayed open until iOS
// ended the VPN at its 50 MB. The price is that a lazy outbound may be created again for its lookup.
type ipLookupQueue struct {
	access  sync.Mutex
	asleep  bool
	awake   context.Context
	cancel  context.CancelFunc
	waiting []ipLookup
}

// With access held, add queues lookup when no slot is free; else it takes the slot, and the caller runs the lookup.
func (q *ipLookupQueue) add(slots chan struct{}, lookup ipLookup) (queued bool) {
	select {
	case slots <- struct{}{}:
		return false
	default:
		q.waiting = append(q.waiting, lookup)
		return true
	}
}

// next is the lookup that takes over the slot of one that ended. With none waiting it frees the
// slot, under the lock: a lookup added meanwhile finds the slot free, or is seen here.
func (q *ipLookupQueue) next(slots chan struct{}) (lookup ipLookup, found bool) {
	q.access.Lock()
	defer q.access.Unlock()
	if len(q.waiting) == 0 {
		q.waiting = nil
		<-slots
		return ipLookup{}, false
	}
	lookup = q.waiting[0]
	q.waiting[0] = ipLookup{}
	q.waiting = q.waiting[1:]
	return lookup, true
}

// runIpLookup runs a lookup that has a slot, and hands the slot to the next one that waits.
func (m *OutboundMonitoring) runIpLookup(lookup ipLookup, hold func()) {
	defer hold()
	tag, out := lookup.tag, lookup.out
	info := m.lookUpExit(lookup.ctx, tag, out)
	m.ipLookingUp.CompareAndDelete(out.outbound, lookup.ctx)
	if lookup.ctx.Err() != nil {
		info = nil
	}
	if info != nil {
		m.recordExitIpInfo(lookup.ctx, tag, out, info)
	}
	m.nextIpLookup()
	if info != nil {
		m.saveLateIpInfo()
	}
	if lookup.ctx.Err() != nil {
		return
	}
	if !m.registeredNow(tag, out) {
		return // a hot reload meanwhile replaced it: the server to learn is the new one's
	}
	m.learnServerIpInfo(lookup.ctx, tag, out, info) // the exit tells whether the server is it; held still
}

// nextIpLookup starts the next lookup that is still wanted in the slot of one that ended.
func (m *OutboundMonitoring) nextIpLookup() {
	for {
		lookup, found := m.ipWaiting.next(m.ipLookups)
		if !found {
			return
		}
		if lookup.ctx.Err() == nil && m.registeredNow(lookup.tag, lookup.out) {
			go m.runIpLookup(lookup, adapter.AcquireOutbound(m.ctx, lookup.out.outbound))
			return
		}
		m.ipLookingUp.CompareAndDelete(lookup.out.outbound, lookup.ctx) // closed, asleep or replaced while it waited
	}
}

// registeredNow says whether the outbound of out is still the one tagged tag.
func (m *OutboundMonitoring) registeredNow(tag string, out *outboundState) bool {
	state, registered := m.reg().outbounds[tag]
	return registered && state.outbound == out.outbound
}

// lookUpExit asks, through the outbound, where its exit is; nil when the lookup failed or the
// monitoring was closed. Each service may take as long as a URL test: with that as the time of the
// whole lookup, the first one that did not answer ended it, and no other was asked.
func (m *OutboundMonitoring) lookUpExit(parent context.Context, tag string, out *outboundState) *ipinfo.IpInfo {
	ctx, cancel := context.WithTimeout(parent, ipinfo.LookupTries*m.timeoutFactor(out.outbound)*m.urlTestTimeout)
	defer cancel()
	if ctx.Err() != nil {
		return nil
	}
	info, _, err := ipinfo.GetIpInfo(m.logger, ctx, out.outbound, m.ipInfoURL)
	if err != nil {
		m.logger.Info("MONITORING IP of ", tag, ": unknown: ", err)
		return nil
	}
	if info == nil {
		m.logger.Info("MONITORING IP of ", tag, ": unknown")
		return nil
	}
	return info
}

// recordExitIpInfo stores the exit's IP info looked up through out, merged into what is known.
// The delay of the test is not touched: it is already the result, and a later test's result is
// left as it is.
func (m *OutboundMonitoring) recordExitIpInfo(ctx context.Context, tag string, out *outboundState, info *ipinfo.IpInfo) {
	// the state of now: a hot reload meanwhile gave every outbound a new one (buildRegistry), and
	// what is written to the old one is lost
	state, registered := m.reg().outbounds[tag]
	if !registered || state.outbound != out.outbound || m.ctx.Err() != nil {
		return // removed or replaced meanwhile: the answer is about the old one's exit
	}
	state.mu.Lock()
	// Sleep cancels this context before wake can start a newer lookup.
	if ctx.Err() != nil {
		state.mu.Unlock()
		return
	}
	state.history.IpInfo = mergeIpInfo(state.history.IpInfo, info)
	state.history.IpInfoFromCache = false
	// under a staged test's early miss the delay is no result yet (applyInterim): the storage
	// gets the IP with the result that ends it
	tentative := state.tentative
	if !tentative {
		m.storeHistory(tag, state.history)
	}
	groupTags := state.groupTags
	history := state.history
	state.mu.Unlock()
	m.cacheDirty.Store(true)
	m.logger.Info("MONITORING IP of ", tag, ": ", info)
	m.emitGroupEvent(groupTags)
	m.keepTopPlaceLearned(tag, out.outbound, history)
}

// saveLateIpInfo saves the history when the last running lookup ends outside a cycle: a cycle
// saves at its end, and what a lookup learns after it would otherwise wait for the next cycle, or
// the stop, to reach the cache.
func (m *OutboundMonitoring) saveLateIpInfo() {
	if m.cycleRunning.Load() || len(m.ipLookups) > 0 || m.ctx.Err() != nil {
		return
	}
	if m.cacheDirty.Swap(false) {
		m.saveHistory()
	}
}
