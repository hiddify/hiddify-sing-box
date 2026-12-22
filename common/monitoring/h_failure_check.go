package monitoring

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// The failure check: an outbound is tested every interval (minutes), but its connections tell at
// once that it went down. The router reports every connection through an outbound: answered when
// the destination's first byte came back, failed when it could not be opened, or when the outbound
// closed it before any answer although the app had spoken (route/h_dial_observer.go). When
// connections to several different sites fail through an outbound within a short time, and none
// was answered meanwhile, the outbound is suspect. Sites that answered before, through any outbound
// in this run, say so by themselves. One that never did may be down, or blocked at its end,
// whatever the outbound: when enough sites fail only with those counted, the outbound is tested
// without a mark, and compared with others (h_failure_proof.go).
//
// A suspect outbound is marked unavailable for now, tentative as a staged test's miss is (see
// confirmed): the app shows it, its open connections stay, and it is tested at once. The test
// decides: the URL test, and then the sites that failed, each with a TLS handshake to its port 443
// (carriesSites). It fails, and the outbound is marked failed with that reason (a balancer closes its
// connections then), unless the URL test answers and one of the sites answers through it again. A
// ping alone would not do: a server that accepts every connection and closes it unanswered passes
// its URL test (hiddify-app #2991: a member kept by a lowest-delay group answered every test in
// 150 ms while every site through it got EOF for minutes). Nor would a mark without a test: a
// moment in which several sites failed, or the app's own connections cut at once, closed the
// working downloads and calls of a balancer's member until its next test, an interval later.
//
// Only an outbound whose last result answered is suspected: one that already failed, or was never
// tested, waits for its cycle, as its failures say nothing new. Nor is one suspected sooner than min
// interval after its last test or mark.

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
	since  time.Time       // the first failure counted
	hosts  map[string]bool // the destinations that failed since then: whether each answered before
}

// ObserveDial implements [adapter.DialObserver]. A connection that was answered forgets the
// outbound's failures and notes its destination as one that works; a failed one counts its
// destination. The failures of check.failures different destinations within check.window have the
// outbound tested (testFailing): marked unavailable for now if that many answered before, through
// any outbound; otherwise unmarked, and compared with others.
func (m *OutboundMonitoring) ObserveDial(outboundTag string, destination string, err error) {
	if err == nil {
		if state := m.getState(outboundTag); state != nil && !state.answeredConn.Load() {
			state.answeredConn.Store(true) // see asksAgain
		}
	}
	check := m.failureCheck.Load()
	if check == nil || outboundTag == "" {
		return
	}
	if err == nil {
		m.answered.add(destination)
		if m.answersOnlyPing(destination) {
			return // no more than its URL test says
		}
		if state := m.getState(outboundTag); state != nil && state.failedSites.Load() != nil {
			state.failedSites.Store(nil)
		}
		if _, counted := m.dialFailures.Load(outboundTag); counted {
			m.dialFailures.Delete(outboundTag)
		}
		return
	}
	m.countFailure(check, outboundTag, destination, m.answered.has(destination), err)
}

// ObserveLookupFailure implements [adapter.DialObserver]: a site whose name could not be looked up
// through the outbound failed through it. Never as one known to work, though it may be: its DNS
// server may be what is down, so the outbound is compared with others.
func (m *OutboundMonitoring) ObserveLookupFailure(outboundTag string, name string, err error) {
	check := m.failureCheck.Load()
	if check == nil || m.answersOnlyPing(name) {
		return
	}
	if member := m.selectedOf(outboundTag); member != "" {
		m.countFailure(check, member, name, false, err)
	}
}

// countFailure counts a failure of the site host through outboundTag, known if it answered before,
// and has the outbound tested once enough sites failed.
func (m *OutboundMonitoring) countFailure(check *failureCheck, outboundTag string, host string, known bool, err error) {
	// direct has no server that could be down, and what goes direct is not to be opened through a
	// proxy, as the comparison does
	if state := m.getState(outboundTag); state != nil && state.outbound.Type() == C.TypeDirect {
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
		failures.hosts = make(map[string]bool)
	}
	failures.hosts[host] = failures.hosts[host] || known
	var answeredBefore, others []string
	for site, answered := range failures.hosts {
		if answered {
			answeredBefore = append(answeredBefore, site)
		} else {
			others = append(others, site)
		}
	}
	took := now.Sub(failures.since).Round(time.Second)
	if len(answeredBefore) >= check.failures {
		failures.hosts = nil // counted again from the next failure
	}
	failures.access.Unlock()
	switch {
	case len(answeredBefore) >= check.failures:
		m.testFailing(outboundTag, check, fmt.Sprint(len(answeredBefore), " sites failed through it in ", took, ", last: ", err), answeredBefore, false)
	case len(answeredBefore)+len(others) >= check.failures:
		// not counted again from here: the sites that answered before may still reach the number
		m.testFailing(outboundTag, check, fmt.Sprint(len(answeredBefore)+len(others), " sites failed through it in ", took, ", not all known to work, last: ", err), append(answeredBefore, others...), true)
	}
}

// testFailing tests outboundTag at once with sites, the hosts that failed through it
// (carriesSites); the test's result is the outbound's. Without needProof it is first marked
// unavailable for now, tentative, with reason as its error: the groups keep its last result until
// the test ends, so its open connections stay; the catch-all group, which the app reads, shows it
// unavailable for now. With needProof the sites may be the ones that are down: it is not marked,
// and not tested when there is no other outbound to compare it with.
//
// It does so if the outbound's last result answered, no test of it runs, and its last failure check
// is at least check.minInterval ago. An outbound that answered its test more recently than that is
// not marked either, but compared: a ping just answered says nothing of the sites, and one bad from
// the start is found while the first pages fail to open.
func (m *OutboundMonitoring) testFailing(outboundTag string, check *failureCheck, reason string, sites []string, needProof bool) {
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
	// asked before the lock below: it takes the other outbounds' own
	comparable := len(m.othersWorking(state)) > 0
	if m.Parked(outboundTag) || needProof && !comparable {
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
		m.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): its last result did not answer")
		return
	case state.testing:
		state.mu.Unlock()
		return // the running test tells
	case time.Since(state.failureChecked) < check.minInterval:
		state.mu.Unlock()
		return
	case since < check.minInterval && !needProof:
		if !comparable {
			state.mu.Unlock()
			m.logger.Debug("MONITORING ", outboundTag, ": not tested for its failures (", reason, "): tested ", since.Round(time.Second), " ago")
			return
		}
		needProof = true
	}
	state.failureChecked = time.Now()
	if needProof {
		state.mu.Unlock()
		m.logger.Info("MONITORING ", outboundTag, ": ", reason, ": testing it against others")
		m.enqueueTask(&testTask{
			outboundTag: outboundTag,
			cycleID:     m.cycleSeq.Load(),
			priority:    true,
			reason:      "failure check: " + reason,
			sites:       sites,
			needProof:   true,
		})
		return
	}
	// unavailable for now, as a staged test's miss at its mark (applyInterim): the groups keep the
	// confirmed result until the test ends
	if !state.tentative {
		state.confirmed = state.history
		state.confirmed.IsFromCache = state.from_cache
	}
	state.history.Delay = TimeoutDelay
	state.history.Time = time.Now()
	state.history.Error = reason
	state.from_cache = false
	state.tentative = true
	groupTags := state.groupTags
	state.mu.Unlock()
	m.logger.Warn("MONITORING ", outboundTag, ": ", reason, ": unavailable for now, testing it")
	m.emitGroupEvent(groupTags)
	task := &testTask{
		outboundTag: outboundTag,
		cycleID:     m.cycleSeq.Load(),
		priority:    true,
		reason:      "failure check: " + reason,
		sites:       sites,
	}
	if !m.enqueueTask(task) {
		m.logger.Info("MONITORING ", outboundTag, ": a test of it is queued or running: its result tells")
	}
}

// failureCheckSites is how many of the sites that failed are tried again by the test.
const failureCheckSites = 3

// checkSites is the end of a failure check's test, after its URL test answered with history: a few
// of the sites that failed are reached through out again, at once, and the test answered if one of
// them does. Otherwise it failed, with why.
func (m *OutboundMonitoring) checkSites(out adapter.Outbound, history adapter.URLTestHistory, sites []string) (adapter.URLTestHistory, error) {
	ctx, cancel := context.WithTimeout(m.ctx, m.timeoutFactor(out)*m.urlTestTimeout)
	defer cancel()
	results := make(chan error, len(sites))
	for _, site := range sites {
		go func() { results <- siteAnswers(ctx, out, site) }()
	}
	var last error
	for range sites {
		err := <-results
		if err == nil {
			return history, nil
		}
		last = err
	}
	return adapter.URLTestHistory{Time: time.Now(), Delay: TimeoutDelay}, E.Cause(last, "its URL test answered, but none of ", len(sites), " sites that failed through it did")
}

// siteAnswers opens host's port 443 through out and starts a TLS handshake: the host answered if
// any byte came back, as the router counts a connection answered (route/h_dial_observer.go). An
// alert or a certificate that does not verify is an answer too: what is asked is whether the
// outbound carries the site, not whether the site is what it says.
func siteAnswers(ctx context.Context, out adapter.Outbound, host string) error {
	defer adapter.AcquireOutbound(out)() // a lazy outbound stays over the connection
	conn, err := out.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddrHostPort(host, 443))
	if err != nil {
		return err
	}
	defer conn.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	counted := &readCounter{Conn: conn}
	config := &tls.Config{InsecureSkipVerify: true} // only whether bytes come back is asked
	if !M.ParseAddr(host).IsValid() {
		config.ServerName = host
	}
	err = tls.Client(counted, config).HandshakeContext(ctx)
	if err == nil || counted.read.Load() > 0 {
		return nil
	}
	return E.Cause(err, host, " did not answer")
}

// readCounter counts the bytes read from its connection.
type readCounter struct {
	net.Conn
	read atomic.Int64
}

func (c *readCounter) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.read.Add(int64(n))
	return n, err
}

// answeredHostsLimit bounds the hosts remembered as working: past it, the remembered ones are
// forgotten and learned again from the next answers.
const answeredHostsLimit = 4096

// answeredHosts are the destinations (hosts) that answered through some outbound in this run:
// five of them that fail through an outbound say it is down; five that never answered may be down,
// or blocked at their end, themselves.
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
