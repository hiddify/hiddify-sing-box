package monitoring

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

// The failure check: an outbound is tested every interval (minutes), but its connections tell at
// once that it went down. The router reports every connection through an outbound: answered when
// the destination's first byte came back, failed when it could not be opened, or when the outbound
// closed it before any answer although the app had spoken (route/h_dial_observer.go). When
// connections to several different sites fail through an outbound within a short time, and none
// was answered meanwhile, the outbound is marked failed at once, with that reason, so the groups
// move off it in seconds. Only sites that answered before, through any outbound in this run, count:
// one that never did may be down, or blocked at its end, whatever the outbound. The mark is a
// failed result like a test's: it stays until the outbound's next regular test, an interval
// later. No ping decides it: a server that accepts every connection and closes it unanswered
// passes its URL test (hiddify-app #2991: a member kept by a lowest-delay group answered every
// test in 150 ms while every site through it got EOF for minutes). Only an outbound whose last
// result answered is marked: one that already failed, or was never tested, waits for its cycle,
// as its failures say nothing new. Nor is one marked sooner than min interval after its last
// test or mark.

var _ adapter.DialObserver = (*OutboundMonitoring)(nil)

const (
	defaultFailureCheckFailures    = 5
	defaultFailureCheckWindow      = 30 * time.Second
	defaultFailureCheckMinInterval = 30 * time.Second
)

// failureCheck is the failure check of the options; nil is off.
type failureCheck struct {
	failures    int
	window      time.Duration
	minInterval time.Duration
}

func failureCheckOf(options option.MonitoringOptions) *failureCheck {
	if options.FailureCheck == nil {
		return nil
	}
	check := &failureCheck{
		failures:    options.FailureCheck.Failures,
		window:      options.FailureCheck.Window.Build(),
		minInterval: options.FailureCheck.MinInterval.Build(),
	}
	if check.failures <= 0 {
		check.failures = defaultFailureCheckFailures
	}
	if check.window <= 0 {
		check.window = defaultFailureCheckWindow
	}
	if check.minInterval <= 0 {
		check.minInterval = defaultFailureCheckMinInterval
	}
	return check
}

// dialFailures are the failed connections of one outbound since its last one that answered.
type dialFailures struct {
	access sync.Mutex
	since  time.Time           // the first failure counted
	hosts  map[string]struct{} // the destinations that failed since then
}

// ObserveDial implements [adapter.DialObserver]. A connection that was answered forgets the
// outbound's failures and notes its destination as one that works; a failed one counts its
// destination if that answered before, through any outbound, and the failures of check.failures
// different destinations within check.window mark the outbound failed (markFailing).
func (m *OutboundMonitoring) ObserveDial(outboundTag string, destination string, err error) {
	check := m.failureCheck.Load()
	if check == nil || outboundTag == "" {
		return
	}
	if err == nil {
		m.answered.add(destination)
		if _, counted := m.dialFailures.Load(outboundTag); counted {
			m.dialFailures.Delete(outboundTag)
		}
		return
	}
	// the app or the router gave up on it, not the outbound. Not E.IsClosedOrCanceled: it also
	// takes timeouts and resets (ECONNRESET, EOF), the way a dead or blocked server fails
	if E.IsMulti(err, context.Canceled, net.ErrClosed, os.ErrClosed, io.ErrClosedPipe) {
		return
	}
	// only a site known to work counts: one that never answered may be down or blocked at its end,
	// whatever the outbound
	if !m.answered.has(destination) {
		return
	}
	value, _ := m.dialFailures.LoadOrStore(outboundTag, &dialFailures{})
	failures := value.(*dialFailures)
	now := time.Now()
	failures.access.Lock()
	if failures.hosts == nil || now.Sub(failures.since) > check.window {
		failures.since = now
		failures.hosts = make(map[string]struct{})
	}
	failures.hosts[destination] = struct{}{}
	count := len(failures.hosts)
	took := now.Sub(failures.since)
	if count >= check.failures {
		failures.hosts = nil // counted again from the next failure
	}
	failures.access.Unlock()
	if count >= check.failures {
		m.markFailing(outboundTag, check, fmt.Sprint(count, " sites failed through it in ", took.Round(time.Second), ", last: ", err))
	}
}

// markFailing records a failed result for outboundTag, with reason as its error, if its last
// result answered and is at least check.minInterval old, and no test of it runs. The groups
// leave it at once; its next regular test, an interval later, tells again.
func (m *OutboundMonitoring) markFailing(outboundTag string, check *failureCheck, reason string) {
	m.access.Lock()
	running := m.started && !m.closed
	m.access.Unlock()
	if !running {
		return
	}
	state := m.getState(outboundTag)
	if state == nil {
		m.dialFailures.Delete(outboundTag) // not monitored (a reload removed it): nothing reads them
		return
	}
	if _, isGroup := m.reg().groups[outboundTag]; isGroup {
		return // a group carries its members' connections; the member is what failed
	}
	if m.Parked(outboundTag) {
		return
	}
	state.mu.Lock()
	last, fromCache := state.history, state.from_cache
	if state.tentative { // a staged test's early miss: the last result is the confirmed one
		last, fromCache = state.confirmed, state.confirmed.IsFromCache
	}
	since := time.Since(last.Time)
	switch {
	case !Worked(last.Delay, fromCache):
		state.mu.Unlock()
		m.logger.Debug("MONITORING ", outboundTag, ": not marked for its failures (", reason, "): its last result did not answer")
		return
	case state.testing:
		state.mu.Unlock()
		return // the running test tells
	case since < check.minInterval:
		state.mu.Unlock()
		m.logger.Debug("MONITORING ", outboundTag, ": not marked for its failures (", reason, "): tested ", since.Round(time.Second), " ago")
		return
	}
	// a failed result, as a failed test records it (applyResult): its time starts the wait for the
	// next regular test, its error says why; what the last test learned (IP, IPv6, jitter) stays
	state.history.Delay = TimeoutDelay
	state.history.Time = time.Now()
	state.history.Error = reason
	state.from_cache = false
	state.tentative = false
	state.invalid = false // not tested again before its interval: a ping would pass, see above
	m.storeHistory(outboundTag, state.history)
	groupTags := state.groupTags
	state.mu.Unlock()
	m.logger.Warn("MONITORING result ", outboundTag, ": failed: ", reason)
	m.emitGroupEvent(groupTags)
	m.flushSelectionEvents(outboundTag) // wanted now: past the debounce, as a selection is
}

// answeredHostsLimit bounds the hosts remembered as working: past it, the remembered ones are
// forgotten and learned again from the next answers.
const answeredHostsLimit = 4096

// answeredHosts are the destinations (hosts) that answered through some outbound in this run. A
// failure counts only for one of them: five sites that worked before and fail now say the
// outbound is down; five that never answered may be down, or blocked at their end, themselves.
type answeredHosts struct {
	access sync.Mutex
	hosts  map[string]struct{}
}

func (a *answeredHosts) add(host string) {
	a.access.Lock()
	defer a.access.Unlock()
	if _, known := a.hosts[host]; known {
		return
	}
	if a.hosts == nil || len(a.hosts) >= answeredHostsLimit {
		a.hosts = make(map[string]struct{})
	}
	a.hosts[host] = struct{}{}
}

func (a *answeredHosts) has(host string) bool {
	a.access.Lock()
	defer a.access.Unlock()
	_, known := a.hosts[host]
	return known
}
