package monitoring

import (
	"slices"
	"strings"
	"sync"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
)

// Which outbounds may see a site. The comparison (h_failure_proof.go) opens a site through an
// outbound that the app's connection did not use, and the user's route rules may not allow that: a
// private name that a rule sends to one proxy was shown to three others, and a site kept for a group
// of proxies was opened from outside it. So the router tells the outbound it chose for each site that
// failed, and the site is opened only through that one, or, of a group, through what the group can
// select. A site that connections were routed to several outbounds for (rules by app, or by port) is
// opened only through what all of them lead to. One whose route is not known is not compared.

// siteRoutes are the outbounds the route rules chose for the sites that failed.
type siteRoutes struct {
	access sync.Mutex
	routes map[string][]string
}

func (r *siteRoutes) add(site, outboundTag string) {
	r.access.Lock()
	defer r.access.Unlock()
	known := r.routes[site]
	if slices.Contains(known, outboundTag) {
		return
	}
	if r.routes == nil || known == nil && len(r.routes) >= answeredHostsLimit {
		r.routes = make(map[string][]string) // learned again from the next failures
	}
	r.routes[site] = append(slices.Clone(known), outboundTag) // a new one: of may have handed out the old
}

func (r *siteRoutes) of(site string) []string {
	r.access.Lock()
	defer r.access.Unlock()
	return r.routes[site]
}

// ObserveRoute implements [adapter.DialObserver].
func (m *OutboundMonitoring) ObserveRoute(destination string, outboundTag string) {
	if outboundTag != "" && m.failureCheck.Load() != nil {
		m.siteRoutes.add(destination, outboundTag)
	}
}

// ForgetRoutes forgets where the sites were routed: a hot reload changed the rules, or the groups.
func (m *OutboundMonitoring) ForgetRoutes() {
	m.siteRoutes.access.Lock()
	defer m.siteRoutes.access.Unlock()
	m.siteRoutes.routes = nil
}

// siteCarriers returns a function that tells the outbounds a site may be opened through. It keeps
// what it found, as most sites have the same route.
func (m *OutboundMonitoring) siteCarriers() func(site string) map[string]bool {
	registry := m.reg()
	found := make(map[string]map[string]bool)
	return func(site string) map[string]bool {
		routes := m.siteRoutes.of(site)
		if len(routes) == 0 {
			return nil
		}
		key := strings.Join(routes, "\x00")
		carriers, known := found[key]
		if known {
			return carriers
		}
		carriers = registry.leadsTo(routes[0])
		for _, route := range routes[1:] {
			others := registry.leadsTo(route)
			for tag := range carriers {
				if !others[tag] {
					delete(carriers, tag)
				}
			}
		}
		found[key] = carriers
		return carriers
	}
}

// leadsTo are the outbounds a connection routed to tag can go through: tag itself, or what a group
// can select, through nested groups.
func (r *monitoringRegistry) leadsTo(tag string) map[string]bool {
	leaves, seen := make(map[string]bool), make(map[string]bool)
	var walk func(tag string)
	walk = func(tag string) {
		if seen[tag] {
			return
		}
		seen[tag] = true
		group, isGroup := r.groups[tag]
		if !isGroup {
			leaves[tag] = true
			return
		}
		for member := range group.outbounds {
			walk(member)
		}
	}
	if tag != "" { // the group of every outbound
		walk(tag)
	}
	return leaves
}

// comparesWith reports whether other is an outbound to compare the outbound of state with. Not a
// group, whose member may be the same outbound, nor a direct one, which says nothing of what a proxy
// can carry, nor one that goes through this outbound, nor one that rests.
func (m *OutboundMonitoring) comparesWith(registry *monitoringRegistry, state *outboundState, tag string, other *outboundState) bool {
	if tag == state.outbound.Tag() || other.outbound.Type() == C.TypeDirect || slices.Contains(other.dependencies, state.outbound.Tag()) {
		return false
	}
	_, isGroup := registry.groups[tag]
	return !isGroup && !m.parked(tag, other)
}

// comparable reports whether one of sites may be opened through an outbound to compare the outbound
// of state with, though it may not work now.
func (m *OutboundMonitoring) comparable(state *outboundState, sites []string) bool {
	check := m.failureCheck.Load()
	if check == nil {
		return true // off: with none to ask (othersWorking), the next ping brings the outbound back
	}
	if check.disableComparison {
		return false
	}
	registry, carriers := m.reg(), m.siteCarriers()
	for _, site := range sites {
		for tag := range carriers(site) {
			if other, ok := registry.outbounds[tag]; ok && m.comparesWith(registry, state, tag, other) {
				return true
			}
		}
	}
	return false
}

// othersFor are the outbounds to try each of sites through, of those that work now (othersWorking);
// a site without any is left out.
func (m *OutboundMonitoring) othersFor(state *outboundState, sites []string) map[string][]adapter.Outbound {
	working, carriers := m.othersWorking(state), m.siteCarriers()
	others := make(map[string][]adapter.Outbound)
	if len(working) == 0 {
		return others
	}
	for _, site := range sites {
		allowed := carriers(site)
		for _, other := range working {
			if len(others[site]) == failureProofOutbounds {
				break
			}
			if allowed[other.Tag()] {
				others[site] = append(others[site], other)
			}
		}
	}
	return others
}
