package monitoring

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing-box/hiddify/redact"
)

// defaultRemembered is option.MonitoringOptions.Remembered when unset.
const defaultRemembered = 1000

// rememberedResults are the last results of outbounds that worked and that the config no longer
// has: the user went to another profile. Only the running config's results used to be saved, so
// every change of profile lost which of the other one's outbounds worked, and going back tested
// them all as new ones.
//
// The profile they are of may be deleted, or encrypted: they are kept without what tells its servers,
// by hiddenKey and as withoutServer leaves them.
type rememberedResults struct {
	access  sync.Mutex
	limit   int
	results map[string]adapter.URLTestHistory // by hiddenKey
}

func newRememberedResults(limit int) *rememberedResults {
	if limit == 0 {
		limit = defaultRemembered
	}
	return &rememberedResults{limit: max(limit, 0), results: make(map[string]adapter.URLTestHistory)}
}

// hiddenKey is what a result is kept by when the tag of its outbound, the name of a server, must not be read
// in the cache file.
func hiddenKey(tag string) string {
	sum := sha256.Sum256([]byte(tag))
	return hiddenKeyPrefix + hex.EncodeToString(sum[:12])
}

const hiddenKeyPrefix = "sha256:"

// withoutServer is result without the addresses of the server and of its exit: the country stays.
func withoutServer(result adapter.URLTestHistory) adapter.URLTestHistory {
	if result.IpInfo != nil {
		result.IpInfo = &ipinfo.IpInfo{CountryCode: result.IpInfo.CountryCode}
	}
	result.ServerIpInfo = nil
	result.Error = "" // it may name the server
	return result
}

// savedResults are the results of the running outbounds as they are saved: those of an encrypted
// profile without what tells its servers.
func savedResults(running map[string]*adapter.URLTestHistory) map[string]*adapter.URLTestHistory {
	if !redact.Active() {
		return running
	}
	hidden := make(map[string]*adapter.URLTestHistory, len(running))
	for tag, result := range running {
		result := withoutServer(*result)
		hidden[hiddenKey(tag)] = &result
	}
	return hidden
}

// takeSaved is the result of tag in saved, which it leaves; nil without one.
func takeSaved(saved map[string]*adapter.URLTestHistory, tag string) *adapter.URLTestHistory {
	key := hiddenKey(tag)
	result := saved[tag]
	if result == nil {
		result = saved[key]
	}
	delete(saved, tag)
	delete(saved, key)
	return result
}

// add keeps the results of outbounds that worked, now or before, and of all of them the newest up
// to the limit. One that never worked is no better to try than an untested one.
func (r *rememberedResults) add(results map[string]adapter.URLTestHistory) {
	r.access.Lock()
	defer r.access.Unlock()
	for tag, result := range results {
		if result.LastGood > 0 || pingAlive(int32(result.Delay)) {
			result.Transfer, result.TransferTime, result.TransferAt = nil, 0, time.Time{} // of the run that checked it
			if !strings.HasPrefix(tag, hiddenKeyPrefix) {
				tag = hiddenKey(tag)
			}
			r.results[tag] = withoutServer(result)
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
	result, ok := r.results[hiddenKey(tag)]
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
		delete(r.results, hiddenKey(tag))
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
