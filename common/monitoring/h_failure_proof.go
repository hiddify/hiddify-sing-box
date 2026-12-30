package monitoring

import (
	"cmp"
	"context"
	"errors"
	"net/url"
	"slices"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	C "github.com/sagernet/sing-box/constant"
	E "github.com/sagernet/sing/common/exceptions"
)

// The proof by comparison, for sites that failed through an outbound and never answered in this
// run. They may be down or blocked at their end, or the outbound may be one that answers its ping
// and carries nothing: from its own connections alone the two look the same, and an outbound bad
// from the start stayed selected, as no site ever answered to be missed. What tells them apart is
// another outbound: a site that answers through that one, and not through this one, is not down.
//
// A site whose name could not be looked up through the outbound counts the same way
// (ObserveLookupFailure): through one that carries nothing, no name is resolved and the apps open no
// connection at all.
//
// So such an outbound is tested, its URL test and then the sites (carriesSites),
// and it fails only if a site answers through another working outbound. If none does, or there is
// no other to ask, nothing is said against it and its result stands.
//
// An outbound that failed for its sites passes its URL test at the next cycle again, as it did
// before: it keeps the sites (outboundState.failedSites), and every later test asks for them too,
// with the same proof, until one answers through it or none answers anywhere.

// failureProofOutbounds is how many other outbounds the sites are tried through.
const failureProofOutbounds = 3

// answersOnlyPing reports whether host is the host of a test URL. That it answered through an
// outbound says no more than the URL test does, and the apps ask for it themselves: Android checks
// its connection with the same URLs.
func (m *OutboundMonitoring) answersOnlyPing(host string) bool {
	return slices.ContainsFunc(m.testURLs(), func(link string) bool {
		parsed, err := url.Parse(link)
		return err == nil && parsed.Hostname() == host
	})
}

// sitesOf are the sites a test of the outbound asks for after its URL test, and whether they need
// the proof: those of a failure check, or those the outbound failed for before.
func sitesOf(task *testTask, state *outboundState) (sites []string, needProof bool) {
	if len(task.sites) > 0 {
		return task.sites, task.needProof
	}
	if failed := state.failedSites.Load(); failed != nil {
		return *failed, true
	}
	return nil, false
}

// tentativeOnly is interim without the delay of a URL test that answers: it is not the result yet
// of a test that asks for sites too, and a group would move to the outbound for that moment.
func tentativeOnly(interim func(adapter.URLTestHistory, bool)) func(adapter.URLTestHistory, bool) {
	return func(history adapter.URLTestHistory, tentative bool) {
		if tentative {
			interim(history, true)
		}
	}
}

// carriesSites is the end of a test that asks for sites, after its URL test answered with history:
// see checkSites, and with needProof the proof above. It keeps the sites for the next tests of an
// outbound that failed for them, and forgets them once it did not.
func (m *OutboundMonitoring) carriesSites(state *outboundState, history adapter.URLTestHistory, sites []string, needProof bool) (adapter.URLTestHistory, error) {
	sites = sites[:min(len(sites), failureCheckSites)]
	failed, err := m.checkSites(state.outbound, history, sites)
	if err != nil && needProof {
		site, through := m.siteThatAnswers(state, sites)
		if site == "" {
			m.logger.Info("MONITORING ", state.outbound.Tag(), ": ", err, ", nor through another outbound: kept")
			err = nil
		} else {
			m.answered.add(site)
			err = E.Cause(err, site, " answers through ", through)
		}
	}
	if err != nil {
		m.withCurrent(state, func(current *outboundState) { current.failedSites.Store(&sites) })
		m.logger.Warn("MONITORING result ", state.outbound.Tag(), ": failed: ", err)
		return failed, err
	}
	m.withCurrent(state, func(current *outboundState) { current.failedSites.Store(nil) })
	return history, nil
}

// othersAnswer reports whether the test URL answers through another working outbound now. When it
// does not, a failed URL test of a check that needs proof is the network's: without a signal every
// site and every outbound fails.
func (m *OutboundMonitoring) othersAnswer(state *outboundState) bool {
	others := m.othersWorking(state)
	ctx, cancel := context.WithTimeout(m.ctx, m.urlTestTimeout)
	defer cancel() // the first answer ends the others
	answers := make(chan bool, len(others))
	link := m.currentURL()
	for _, other := range others {
		go func() {
			defer adapter.AcquireOutbound(other)()
			_, err := urltest.URLTest(ctx, link, other)
			answers <- err == nil
		}()
	}
	for range others {
		if <-answers {
			return true
		}
	}
	return false
}

// dropCheck ends a failure check that proved nothing: the outbound keeps its result.
func (m *OutboundMonitoring) dropCheck(task *testTask, state *outboundState) {
	m.logger.Info("MONITORING ", task.outboundTag, ": failed its test, as the others did: the network's, kept")
	m.withCurrent(state, func(current *outboundState) {
		current.mu.Lock()
		current.priorityQueued = false
		if current.tentative { // a notice is no result either
			current.history = current.confirmed
			current.history.IsFromCache = false
			current.tentative = false
		}
		groupTags := current.groupTags
		current.mu.Unlock()
		m.emitGroupEvent(groupTags)
	})
	m.abandon(task, errNothingProved)
}

var errNothingProved = errors.New("no outbound answers: nothing is said of this one")

// siteThatAnswers returns the first of sites that answers through another working outbound, and
// that outbound; empty if none does.
func (m *OutboundMonitoring) siteThatAnswers(state *outboundState, sites []string) (site string, through string) {
	others := m.othersWorking(state)
	type answer struct{ site, through string }
	ctx, cancel := context.WithTimeout(m.ctx, m.urlTestTimeout)
	defer cancel() // the first answer ends the others
	answers := make(chan answer, len(others)*len(sites))
	for _, other := range others {
		for _, host := range sites {
			go func() {
				if siteAnswers(ctx, other, host) != nil {
					answers <- answer{}
					return
				}
				answers <- answer{host, other.Tag()}
			}()
		}
	}
	for range cap(answers) {
		if found := <-answers; found.site != "" {
			return found.site, found.through
		}
	}
	return "", ""
}

// othersWorking are the outbounds to compare the outbound of state with: the fastest few that
// answered their last test in this run, those that carried a connection first. Not a group, whose
// member may be the same outbound, nor a direct one, which says nothing of what a proxy can carry,
// nor one that goes through this outbound.
func (m *OutboundMonitoring) othersWorking(state *outboundState) []adapter.Outbound {
	// Check again when a queued comparison runs after a schedule change.
	if check := m.failureCheck.Load(); check == nil || check.disableComparison {
		return nil
	}
	type candidate struct {
		outbound adapter.Outbound
		carried  bool
		delay    uint16
	}
	var candidates []candidate
	registry := m.reg()
	for tag, other := range registry.outbounds {
		if other == state || other.outbound.Type() == C.TypeDirect || slices.Contains(other.dependencies, state.outbound.Tag()) {
			continue
		}
		if _, isGroup := registry.groups[tag]; isGroup || m.parked(tag, other) {
			continue
		}
		other.mu.Lock()
		works, delay := other.workedLocked() && !other.tentative, other.history.Delay
		other.mu.Unlock()
		if works {
			candidates = append(candidates, candidate{other.outbound, other.answeredConn.Load(), delay})
		}
	}
	slices.SortFunc(candidates, func(a, b candidate) int {
		if a.carried != b.carried {
			if a.carried {
				return -1
			}
			return 1
		}
		return cmp.Compare(a.delay, b.delay)
	})
	var others []adapter.Outbound
	for _, c := range candidates[:min(len(candidates), failureProofOutbounds)] {
		others = append(others, c.outbound)
	}
	return others
}
