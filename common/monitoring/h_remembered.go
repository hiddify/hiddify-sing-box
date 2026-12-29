package monitoring

import (
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// defaultRemembered is option.MonitoringOptions.Remembered when unset.
const defaultRemembered = 1000

// rememberedResults are the last results of outbounds that worked and that the config no longer
// has: the user went to another profile. Only the running config's results used to be saved, so
// every change of profile lost which of the other one's outbounds worked, and going back tested
// them all as new ones.
type rememberedResults struct {
	access  sync.Mutex
	limit   int
	results map[string]adapter.URLTestHistory
}

func newRememberedResults(limit int) *rememberedResults {
	if limit == 0 {
		limit = defaultRemembered
	}
	return &rememberedResults{limit: max(limit, 0), results: make(map[string]adapter.URLTestHistory)}
}

// add keeps the results of outbounds that worked, now or before, and of all of them the newest up
// to the limit. One that never worked is no better to try than an untested one.
func (r *rememberedResults) add(results map[string]adapter.URLTestHistory) {
	r.access.Lock()
	defer r.access.Unlock()
	for tag, result := range results {
		if result.LastGood > 0 || pingAlive(int32(result.Delay)) {
			result.Transfer, result.TransferTime, result.TransferAt = nil, 0, time.Time{} // of the run that checked it
			r.results[tag] = result
		}
	}
	if len(r.results) <= r.limit {
		return
	}
	tags := make([]string, 0, len(r.results))
	for tag := range r.results {
		tags = append(tags, tag)
	}
	slices.SortFunc(tags, func(a, b string) int { return r.results[b].Time.Compare(r.results[a].Time) })
	for _, tag := range tags[r.limit:] {
		delete(r.results, tag)
	}
}

// get is the result remembered of tag, marked as one of the cache.
func (r *rememberedResults) get(tag string) (adapter.URLTestHistory, bool) {
	r.access.Lock()
	defer r.access.Unlock()
	result, ok := r.results[tag]
	markCached(&result)
	return result, ok
}

// putInto adds the remembered results to those to save, which win.
func (r *rememberedResults) putInto(saved map[string]*adapter.URLTestHistory) {
	r.access.Lock()
	defer r.access.Unlock()
	for tag, result := range r.results {
		if _, running := saved[tag]; !running {
			saved[tag] = &result
		}
	}
}

// forget drops what registry has a state for: from now on that one is saved.
func (r *rememberedResults) forget(registry *monitoringRegistry) {
	r.access.Lock()
	defer r.access.Unlock()
	for tag := range registry.outbounds {
		delete(r.results, tag)
	}
}

// markCached marks what the result says of the outbound as not looked up in this run.
func markCached(result *adapter.URLTestHistory) {
	result.IpInfoFromCache = result.IpInfo != nil
	result.IPv6FromCache = result.IPv6 != nil
	result.ServerIpInfoFromCache = result.ServerIpInfo != nil
}

// rememberRemoved keeps the results of the outbounds a hot reload removed, and tells the IPv6
// knowledge what is remembered of the ones it brought back.
func (m *OutboundMonitoring) rememberRemoved(previous, registry *monitoringRegistry) {
	m.remembered.forget(registry)
	removed := make(map[string]adapter.URLTestHistory)
	for tag, state := range previous.outbounds {
		if _, kept := registry.outbounds[tag]; kept {
			continue
		}
		if _, isGroup := previous.groups[tag]; isGroup {
			continue
		}
		state.mu.Lock()
		if state.tentative { // the miss of a test that will not end
			removed[tag] = state.confirmed
		} else {
			removed[tag] = state.history
		}
		state.mu.Unlock()
	}
	if len(removed) > 0 {
		m.remembered.add(removed)
		m.cacheDirty.Store(true)
	}
	for tag, state := range registry.outbounds {
		if _, existed := previous.outbounds[tag]; existed {
			continue
		}
		state.mu.Lock()
		carried := state.history.IPv6
		state.mu.Unlock()
		if carried != nil && !m.knowsIPv6(tag) {
			m.recordIPv6(tag, *carried)
		}
	}
}

func (m *OutboundMonitoring) knowsIPv6(tag string) bool {
	m.ipv6Access.Lock()
	defer m.ipv6Access.Unlock()
	return m.ipv6[tag] != nil
}
