package monitoring

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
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
// and is not let go between them, so the lookup never creates it again.
func (m *OutboundMonitoring) learnIpInfo(tag string, out *outboundState, due bool, hold func()) {
	if !due {
		m.learnServerIpInfo(tag, out, nil) // holds it on its own, before the test lets it go
		hold()
		return
	}
	if _, running := m.ipLookingUp.LoadOrStore(out.outbound, struct{}{}); running {
		hold()
		return // its end learns the server too
	}
	go func() {
		defer hold()
		info := m.lookUpExit(tag, out)
		m.ipLookingUp.Delete(out.outbound)
		if info != nil {
			m.recordExitIpInfo(tag, out, info)
			m.saveLateIpInfo()
		}
		if m.ctx.Err() != nil {
			return
		}
		// a hot reload meanwhile replaced it: the server to learn is the new one's
		if state, registered := m.reg().outbounds[tag]; !registered || state.outbound != out.outbound {
			return
		}
		m.learnServerIpInfo(tag, out, info) // the exit tells whether the server is it; held still
	}()
}

// lookUpExit asks, through the outbound, where its exit is, once a slot is free; nil when the
// lookup failed or the monitoring was closed.
func (m *OutboundMonitoring) lookUpExit(tag string, out *outboundState) *ipinfo.IpInfo {
	select {
	case m.ipLookups <- struct{}{}:
		defer func() { <-m.ipLookups }()
	case <-m.ctx.Done():
		return nil
	}
	ctx, cancel := context.WithTimeout(m.ctx, m.timeoutFactor(out.outbound)*m.urlTestTimeout)
	defer cancel()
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
func (m *OutboundMonitoring) recordExitIpInfo(tag string, out *outboundState, info *ipinfo.IpInfo) {
	// the state of now: a hot reload meanwhile gave every outbound a new one (buildRegistry), and
	// what is written to the old one is lost
	state, registered := m.reg().outbounds[tag]
	if !registered || state.outbound != out.outbound || m.ctx.Err() != nil {
		return // removed or replaced meanwhile: the answer is about the old one's exit
	}
	state.mu.Lock()
	state.history.IpInfo = mergeIpInfo(state.history.IpInfo, info)
	country := proxyCountry(tag, &state.history)
	state.history.IpInfoFromCache = false
	// under a staged test's early miss the delay is no result yet (applyInterim): the storage
	// gets the IP with the result that ends it
	tentative := state.tentative
	if !tentative {
		m.storeHistory(tag, state.history)
	}
	groupTags := state.groupTags
	state.mu.Unlock()
	m.cacheDirty.Store(true)
	m.logger.Info("MONITORING IP of ", tag, ": ", info)
	m.emitGroupEvent(groupTags)
	m.keepTopCountryLearned(tag, out.outbound, country)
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

// keepTopCountryLearned gives keep top the country of a proxy whose exit was looked up after its
// test was noted (keepTopNoted): keep_top.countries leaves out a tested proxy whose country is
// not known, and the lookup no longer ends before the test does.
func (m *OutboundMonitoring) keepTopCountryLearned(tag string, outbound adapter.Outbound, country string) {
	if !m.parkLazy.Load() || country == "" {
		return
	}
	k := &m.keepTop
	k.access.Lock()
	defer k.access.Unlock()
	if owner, managed := k.owners[tag]; !managed || owner != outbound || !k.on {
		return
	}
	ping := k.pings[tag]
	if ping == nil || ping.Country == country {
		return
	}
	ping.Country = country
	if len(k.countries) > 0 {
		m.keepTopEvaluateLocked()
	}
}
