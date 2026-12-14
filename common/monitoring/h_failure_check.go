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
// once that it went down. When the router's connections to several different sites fail to open
// through an outbound within a short time, and none opened meanwhile, the outbound is tested
// again at once, with the URL test only (no IP lookup, IPv6 or jitter), so the groups move off it
// in seconds. Only an outbound whose last result answered is tested: one that already failed, or
// was never tested, waits for its cycle, as its failures say nothing new. Nor is one tested again
// sooner than min interval after its last test.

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

// dialFailures are the failed connections of one outbound since its last one that opened.
type dialFailures struct {
	access sync.Mutex
	since  time.Time           // the first failure counted
	hosts  map[string]struct{} // the destinations that failed since then
}

// ObserveDial implements [adapter.DialObserver]. A connection that opened forgets the
// outbound's failures; a failed one counts its destination, and the failures of check.failures
// different destinations within check.window test the outbound (checkFailing).
func (m *OutboundMonitoring) ObserveDial(outboundTag string, destination string, err error) {
	check := m.failureCheck.Load()
	if check == nil || outboundTag == "" {
		return
	}
	if err == nil {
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
		m.checkFailing(outboundTag, check, fmt.Sprint(count, " sites failed through it in ", took.Round(time.Second), ", last: ", err))
	}
}

// checkFailing tests outboundTag at once, with the URL test only, if its last result answered and
// is at least check.minInterval old.
func (m *OutboundMonitoring) checkFailing(outboundTag string, check *failureCheck, reason string) {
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
	if m.Parked(outboundTag) {
		return
	}
	state.mu.Lock()
	last, fromCache := state.history, state.from_cache
	if state.tentative { // a staged test's early miss: the last result is the confirmed one
		last, fromCache = state.confirmed, state.confirmed.IsFromCache
	}
	answered := Worked(last.Delay, fromCache)
	since := time.Since(last.Time)
	testing := state.testing
	state.mu.Unlock()
	switch {
	case !answered:
		m.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): its last result did not answer")
		return
	case testing:
		return // the running test tells
	case since < check.minInterval:
		m.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): tested ", since.Round(time.Second), " ago")
		return
	}
	if !m.enqueueTask(&testTask{
		outboundTag: outboundTag,
		cycleID:     m.cycleSeq.Load(),
		priority:    true,
		pingOnly:    true,
		reason:      reason,
	}) {
		m.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures: a test of it is queued or running")
	}
}
