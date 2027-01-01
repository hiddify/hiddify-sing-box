package monitoring

import (
	"context"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/option"
)

// quality is what the monitoring measures beyond the URL test: the jitter of every outbound that
// answers (measure_jitter) and the transfer check of the fastest members of each group
// (transfer_check). The schedule sets it as a whole, so a hot reload changes both in place. The
// groups rank by both through one score, see balancer.scored.
type quality struct {
	jitter   bool
	transfer *transferPlan // nil: no transfer check
}

// transferPlan is option.TransferCheckOptions with its defaults. The sizes have none: what is
// moved, and in which direction, is the config's choice (0 moves nothing that way).
type transferPlan struct {
	endpoints   []string
	upload      int
	download    int
	candidates  int
	timeout     time.Duration
	concurrency int     // 0: the monitoring's workers
	rest        float64 // see h_transfer_rest.go
}

const (
	defaultTransferCandidates = 4
	defaultTransferTimeout    = 10 * time.Second
)

// qualityOf is what options measure beyond the URL test. The transfer check is off without
// endpoints, or with nothing to move either way.
func qualityOf(options option.MonitoringOptions) *quality {
	measured := &quality{jitter: options.MeasureJitter}
	check := options.TransferCheck
	if check == nil || len(check.Endpoints) == 0 {
		return measured
	}
	plan := &transferPlan{
		endpoints:   append([]string(nil), check.Endpoints...),
		upload:      max(check.UploadBytes, 0),
		download:    max(check.DownloadBytes, 0),
		candidates:  check.Candidates,
		timeout:     check.Timeout.Build(),
		concurrency: max(check.Concurrency, 0),
		rest:        max(check.Rest, 0),
	}
	if plan.upload == 0 && plan.download == 0 {
		return measured
	}
	if plan.candidates <= 0 {
		plan.candidates = defaultTransferCandidates
	}
	if plan.timeout <= 0 {
		plan.timeout = defaultTransferTimeout
	}
	measured.transfer = plan
	return measured
}

// measures is what the monitoring measures beyond the URL test now.
func (m *OutboundMonitoring) measures() *quality {
	if measured := m.quality.Load(); measured != nil {
		return measured
	}
	return &quality{}
}

// checkTransfers runs the transfer check after a cycle that tested something, before the groups
// take its results: the candidates of every group (transferCandidates) each carry an upload and a
// download through the endpoint. When one of them passed, the endpoint answers, so every
// candidate's result counts; when none did, the endpoint may be what failed, and the check tells
// nothing: those candidates are back to unchecked, and the groups rank as without it.
//
// A result is of the last check only: an outbound that is no candidate now (no longer among the
// fastest, at rest, not answering) is back to unchecked too. It kept its result, and one that
// had failed while it was a candidate ranked last for good, with nothing checking it again. A
// check that a network reset broke, or that was turned off while it ran, records nothing: the
// reset closed its connections, whatever the outbounds carry.
//
// Between two of them the line is left to the user for a while, and the check stops early when what it learns
// is not wanted any more: see h_transfer_rest.go.
func (m *OutboundMonitoring) checkTransfers() {
	plan := m.measures().transfer
	if plan == nil {
		return
	}
	networkSeq := m.networkSeq.Load()
	tags := m.transferCandidates(plan.candidates)
	if len(tags) == 0 {
		m.forgetTransfers(nil)
		return
	}
	ctx, end := m.transferContext()
	defer end()
	if m.networkSeq.Load() != networkSeq || m.cycleAgain.Load() { // told before it could be stopped
		return
	}
	if m.pause != nil && m.pause.IsDevicePaused() { // asleep before it could be stopped
		return
	}
	rest := m.newTransferRest(plan, len(tags))
	results := make([]transferResult, len(tags))
	took := make([]time.Duration, len(tags))       // how long the transfers of a candidate that passed took
	through := make([]adapter.Outbound, len(tags)) // the instances checked: a reload may replace one meanwhile
	concurrency := plan.concurrency
	if concurrency == 0 {
		concurrency = m.workersCount
	}
	slots := make(chan struct{}, max(concurrency, 1))
	var wg sync.WaitGroup
	for i, tag := range tags {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			rest.begins()
			if ctx.Err() != nil {
				return
			}
			var busy time.Duration
			results[i], took[i], busy, through[i] = m.transferOf(ctx, tag, plan)
			sleepUntilDone(ctx, rest.after(busy, results[i] == transferPassed))
		}()
	}
	wg.Wait()
	select {
	case <-m.ctx.Done():
		return
	default:
	}
	if m.networkSeq.Load() != networkSeq {
		m.logger.Info("MONITORING transfer check: broken by a network reset, nothing recorded")
		return
	}
	if m.measures().transfer == nil { // turned off meanwhile: SetSchedule forgot the results
		return
	}
	if ctx.Err() != nil {
		m.logger.Info("MONITORING transfer check: stopped: the outbounds are tested again first, or the device sleeps")
		return
	}
	passed := 0
	for _, result := range results {
		if result == transferPassed {
			passed++
		}
	}
	m.logger.Info("MONITORING transfer check: ", passed, " of ", len(tags), " passed")
	candidates := make(map[string]struct{}, len(tags))
	for i, tag := range tags {
		candidates[tag] = struct{}{}
		if through[i] == nil { // removed by a reload before its turn
			continue
		}
		var transfer *bool
		var transferTime uint32
		if passed > 0 && results[i] != transferUnknown {
			ok := results[i] == transferPassed
			transfer = &ok
			if ok {
				transferTime = max(uint32(took[i].Milliseconds()), 1) // 0 is not measured
			}
		}
		m.setTransfer(tag, transfer, transferTime, through[i])
	}
	m.forgetTransfers(candidates)
	if m.measures().transfer == nil {
		// turned off while the results were recorded: SetSchedule may have forgotten them before
		// the last of them was in, and nothing checks or forgets them after it
		m.forgetTransfers(nil)
	}
}

// runCyclesAgain runs the cycle once more when it was marked for it (cycleAgain) during the
// transfer check, and reports whether an outbound answered. The check goes on for seconds after
// the cycle's tests: a network change during it marked every outbound for a new test and found
// the cycle running, and nothing read the mark after the check, so they kept the results of the
// old network until the next interval.
func (m *OutboundMonitoring) runCyclesAgain() (worked bool) {
	for m.cycleAgain.Swap(false) {
		m.logger.Info("running the monitoring cycle again: outbounds were marked for a new test during the transfer check")
		worked = m.runCycle() || worked
	}
	return worked
}

// forgetTransfers makes every outbound but the ones in keep unchecked again.
func (m *OutboundMonitoring) forgetTransfers(keep map[string]struct{}) {
	reg := m.reg()
	if reg == nil { // before Start
		return
	}
	for tag := range reg.outbounds {
		if _, kept := keep[tag]; !kept {
			m.setTransfer(tag, nil, 0, nil)
		}
	}
}

// transferCandidates are the outbounds the transfer check goes through: of every group, the
// count fastest members that work, by their delay as measured, and the one its selection leads
// to. A member that failed a check before is still a candidate by its delay, so it is checked
// again while it is among them; one that rests (keep top) or is itself a group is not.
func (m *OutboundMonitoring) transferCandidates(count int) []string {
	reg := m.reg()
	chosen := make(map[string]struct{})
	type member struct {
		tag   string
		delay uint16
	}
	for groupTag, grp := range reg.groups {
		if groupTag == "" {
			continue
		}
		members := make([]member, 0, len(grp.outbounds))
		for tag := range grp.outbounds {
			if delay, ok := m.transferCandidate(reg, tag); ok {
				members = append(members, member{tag, delay})
			}
		}
		slices.SortFunc(members, func(a, b member) int {
			if a.delay != b.delay {
				return int(a.delay) - int(b.delay)
			}
			if a.tag < b.tag {
				return -1
			}
			return 1
		})
		for _, member := range members[:min(count, len(members))] {
			chosen[member.tag] = struct{}{}
		}
		if selected := m.selectedOf(groupTag); selected != "" {
			if _, ok := m.transferCandidate(reg, selected); ok {
				chosen[selected] = struct{}{}
			}
		}
	}
	tags := make([]string, 0, len(chosen))
	for tag := range chosen {
		tags = append(tags, tag)
	}
	slices.Sort(tags)
	return tags
}

// transferCandidate is the delay of tag when the transfer check may go through it: a monitored
// outbound, not a group, not at rest, with a working result of this run.
func (m *OutboundMonitoring) transferCandidate(reg *monitoringRegistry, tag string) (uint16, bool) {
	state, ok := reg.outbounds[tag]
	if !ok {
		return 0, false
	}
	if _, isGroup := reg.groups[tag]; isGroup || m.Parked(tag) {
		return 0, false
	}
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.history.Delay, state.workedLocked()
}

// transferResult is what the transfer check learned of one outbound.
type transferResult uint8

const (
	// transferUnknown: no endpoint was tried, or every one refused the request with a non-2xx
	// answer (a rate limit on the outbound's exit IP, say). That answer came back through the
	// outbound, so it is no failure of the outbound; it stays unchecked.
	transferUnknown transferResult = iota
	transferPassed
	transferFailed
)

// transferOf reports what the check learned of tag, each endpoint tried in turn within the
// plan's timeout, how long the transfers took at the endpoint that passed, how long all of them kept the
// line busy, and the instance it went through: nil when tag is no longer monitored.
func (m *OutboundMonitoring) transferOf(parent context.Context, tag string, plan *transferPlan) (result transferResult, took time.Duration, busy time.Duration, through adapter.Outbound) {
	state := m.getState(tag)
	if state == nil {
		return transferUnknown, 0, 0, nil
	}
	release := adapter.AcquireOutbound(m.ctx, state.outbound) // a lazy outbound stays over the check
	defer release()
	timeout := m.timeoutFactor(state.outbound) * plan.timeout
	result = transferUnknown
	for _, endpoint := range plan.endpoints {
		ctx, cancel := context.WithTimeout(parent, timeout)
		dialer := newMovingDialer(state.outbound)
		err := urltest.URLTestTransfer(ctx, endpoint, dialer, plan.upload, plan.download)
		took = time.Since(dialer.start)
		busy += dialer.busy()
		cancel()
		if err == nil {
			m.logger.Debug("outbound ", tag, ": transfer check at ", endpoint, " passed in ", took)
			return transferPassed, took, busy, state.outbound
		}
		m.logger.Debug("outbound ", tag, ": transfer check at ", endpoint, " failed: ", err)
		var rejected *urltest.TransferRejectedError
		if !errors.As(err, &rejected) {
			result = transferFailed
		}
	}
	return result, 0, busy, state.outbound
}

// setTransfer records the transfer check's result of tag, with how long its transfers took in
// ms when it passed (0 otherwise), and when it did, and tells its groups. A result that is the
// same as the one before is recorded too, with its new time: the app shows when it last ran.
// through is the instance the check went through, nil for whichever is there: when a reload
// replaced it meanwhile the result is dropped, as the new instance is unchecked.
func (m *OutboundMonitoring) setTransfer(tag string, transfer *bool, transferTime uint32, through adapter.Outbound) {
	state := m.getState(tag)
	if state == nil || (through != nil && state.outbound != through) {
		return
	}
	state.mu.Lock()
	known := state.history.Transfer
	if known == nil && transfer == nil {
		state.mu.Unlock()
		return
	}
	var at time.Time
	if transfer != nil {
		at = time.Now()
	}
	state.history.Transfer = transfer
	state.history.TransferTime = transferTime
	state.history.TransferAt = at
	if state.tentative {
		// a staged test of it shows a notice: history is that miss, not a result, and is not
		// stored (see applyInterim); the groups read confirmed meanwhile, which takes the result
		state.confirmed.Transfer = transfer
		state.confirmed.TransferTime = transferTime
		state.confirmed.TransferAt = at
	} else {
		m.storeHistory(tag, state.history)
	}
	groupTags := state.groupTags
	state.mu.Unlock()
	if transfer != nil && !*transfer && (known == nil || *known) {
		m.logger.Info("MONITORING transfer ", tag, ": failed, ranked behind the members that did not fail")
	}
	m.emitGroupEvent(groupTags)
}
