package group

import (
	"context"
	"errors"
	"net"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// Hiddify additions to the URL test group, after sing-box-lx (SPEC 054 and 116):
//
//   - urls: more test URLs. A member is up when any of them answers, so one test URL blocked on a
//     network does not mark every member dead.
//   - Penalties: a dial that fails because the path is dead (a timeout or an unreachable network)
//     gives the member a penalty and makes one more try through the best other member. When that
//     works, the group moves to it without closing live connections. A penalty is cleared only by
//     proof of life: a dial or a test that works. When the fastest member has
//     penaltyThreshold penalties, members are ranked by penalties first, then by delay; when every
//     member has them, a test of all members runs at once, at most every penaltyForcedRetestGap.
//   - mode failover: keep the selected member until it fails. Each interval tests only the
//     selected members; when one fails, all members are tested and the fastest is selected.
//     A member that slowed down to more than degradeRatio times the fastest other member, and
//     still is on a second test, is left too (SPEC 126): all members are tested and the group
//     moves when one is more than degradeMoveRatio times faster.

const (
	penaltyThreshold       = 3
	penaltyForcedRetestGap = 2 * time.Minute
	degradeRatio           = 2.0
	degradeMoveRatio       = 1.5
	// failoverRecheckGap is the least time between two tests of the selected member that failed
	// connections ask for, from the end of the last: a destination that refuses every connection
	// must not turn into a stream of tests.
	failoverRecheckGap = 10 * time.Second
)

// isPathDeadDialError tells a dead path (penalty and one more try) from a refused destination,
// which another member would meet too, and from a canceled dial.
func isPathDeadDialError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	if errors.Is(err, syscall.EHOSTUNREACH) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

func (g *URLTestGroup) penaltyOf(tag string) int64 {
	value, loaded := g.penalties.Load(tag)
	if !loaded {
		return 0
	}
	return value.(*atomic.Int64).Load()
}

func (g *URLTestGroup) penaltyAdd(tag string) {
	value, _ := g.penalties.LoadOrStore(tag, new(atomic.Int64))
	value.(*atomic.Int64).Add(1)
}

func (g *URLTestGroup) penaltyReset(tag string) {
	if value, loaded := g.penalties.Load(tag); loaded {
		value.(*atomic.Int64).Store(0)
	}
}

func (g *URLTestGroup) historyOf(detour adapter.Outbound, network string) *adapter.URLTestHistory {
	history := g.history.LoadURLTestHistory(RealTag(detour, network))
	if history == nil || history.Delay == urltest.FailedDelay {
		return nil
	}
	return history
}

// fastestByDelay returns the member with the lowest delay, without tolerance.
func (g *URLTestGroup) fastestByDelay(network string) adapter.Outbound {
	var minDelay uint16
	var minOutbound adapter.Outbound
	for _, detour := range g.outbounds {
		if !common.Contains(detour.Network(), network) {
			continue
		}
		history := g.historyOf(detour, network)
		if history == nil {
			continue
		}
		if minOutbound == nil || history.Delay < minDelay {
			minDelay = history.Delay
			minOutbound = detour
		}
	}
	return minOutbound
}

func (g *URLTestGroup) penaltyEmergency(network string) bool {
	fastest := g.fastestByDelay(network)
	return fastest != nil && g.penaltyOf(fastest.Tag()) >= penaltyThreshold
}

// penaltyBest ranks the members with history by penalties, then by delay, leaving out exclude.
func (g *URLTestGroup) penaltyBest(network string, exclude adapter.Outbound) adapter.Outbound {
	var best adapter.Outbound
	var bestPenalty int64
	var bestDelay uint16
	for _, detour := range g.outbounds {
		if detour == exclude || !common.Contains(detour.Network(), network) {
			continue
		}
		history := g.historyOf(detour, network)
		if history == nil {
			continue
		}
		penalty := g.penaltyOf(detour.Tag())
		if best == nil || penalty < bestPenalty || (penalty == bestPenalty && history.Delay < bestDelay) {
			best, bestPenalty, bestDelay = detour, penalty, history.Delay
		}
	}
	return best
}

// selectForUpdate is the selection of performUpdateCheck: failover keeps the selected member,
// and penalties rank first when the fastest member has too many.
func (g *URLTestGroup) selectForUpdate(network string) (adapter.Outbound, bool) {
	if g.penaltyEmergency(network) {
		if best := g.penaltyBest(network, nil); best != nil {
			return best, true
		}
	}
	if g.failover {
		current := g.selected(network)
		if current != nil && g.historyOf(current, network) != nil {
			if _, degraded := g.degraded.LoadAndDelete(network); degraded {
				if fastest := g.fastestByDelay(network); fastest != nil && fastest != current &&
					float64(g.historyOf(fastest, network).Delay)*degradeMoveRatio < float64(g.historyOf(current, network).Delay) {
					return fastest, true
				}
			}
			return current, true
		}
		if fastest := g.fastestByDelay(network); fastest != nil {
			return fastest, true
		}
	}
	if current := g.selected(network); current != nil && g.fastestByDelay(network) == nil {
		return current, false // no member answers: nothing to move to, and nothing to close live connections for
	}
	return g.Select(network)
}

// updateAfterChange is the check a result stored from outside the group's own tests asks for: a
// connection through a member failed (the router, DialContext), or one member was tested by
// hand. Upstream selects from the results at once. A failover group that lost the result of its
// selected member tests it first, as at every interval: one failed connection, which the
// destination may have refused, is no proof that the member is down, and the results of the
// other members are as old as the last time the selected one failed. The test moves the group
// when it confirms the failure.
func (g *URLTestGroup) updateAfterChange() bool {
	if !g.failover {
		return g.updateWithoutInterrupt()
	}
	if !g.failoverLost() {
		return g.performUpdateCheck()
	}
	if last, _ := g.lastFailoverRecheck.Load().(time.Time); !last.IsZero() && time.Since(last) < failoverRecheckGap {
		return false // the test of the next interval decides
	}
	if g.closed.Load() || !g.failoverRecheckRunning.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer g.failoverRecheckRunning.Store(false)
		g.CheckOutbounds(g.ctx, false)
		g.lastFailoverRecheck.Store(time.Now())
	}()
	return false
}

// updateWithoutInterrupt is performUpdateCheck for the default mode, when a connection through
// a member failed: the group moves to the best member, and leaves the live connections alone.
// Those through the failed member end by themselves when it is down; the others still work, and
// upstream closed them all, so one failed connection broke every download and call of the app.
// The regular tests still move the group and close connections, as upstream does.
func (g *URLTestGroup) updateWithoutInterrupt() bool {
	g.updateAccess.Lock()
	var selected, moved bool
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		outbound, _ := g.selectForUpdate(network)
		if outbound == nil {
			continue
		}
		var previous adapter.Outbound
		if network == N.NetworkTCP {
			previous = g.selectedOutboundTCP.Swap(outbound)
		} else {
			previous = g.selectedOutboundUDP.Swap(outbound)
		}
		if previous != outbound {
			selected = true
			moved = moved || previous != nil
		}
	}
	g.updateAccess.Unlock()
	if moved {
		g.logger.Info("selection moved after a failed connection, live connections kept")
		g.signalSelection()
	}
	return selected
}

// failoverLost reports whether a selected member has no working result.
func (g *URLTestGroup) failoverLost() bool {
	for _, detour := range g.failoverHeld() {
		if g.historyOf(detour, N.NetworkTCP) == nil {
			return true
		}
	}
	return false
}

// selected is the selected member of network, nil when none is selected yet.
func (g *URLTestGroup) selected(network string) adapter.Outbound {
	if network == N.NetworkUDP {
		return g.selectedOutboundUDP.Load()
	}
	return g.selectedOutboundTCP.Load()
}

// pickForDial is the member for a new connection: the selected one, unless penalties rank first.
func (g *URLTestGroup) pickForDial(network string) adapter.Outbound {
	if g.penaltyEmergency(network) {
		if best := g.penaltyBest(network, nil); best != nil {
			return best
		}
	}
	if selected := g.selected(network); selected != nil {
		return selected
	}
	outbound, _ := g.Select(network)
	return outbound
}

// moveSelection moves the group to a member that just proved it works, without closing live
// connections.
func (g *URLTestGroup) moveSelection(network string, detour adapter.Outbound) {
	g.updateAccess.Lock()
	var changed bool
	switch network {
	case N.NetworkTCP:
		changed = g.selectedOutboundTCP.Swap(detour) != detour
	case N.NetworkUDP:
		changed = g.selectedOutboundUDP.Swap(detour) != detour
	}
	g.updateAccess.Unlock()
	if changed {
		g.logger.Info("selection moved to ", detour.Tag(), " after a failed dial")
		g.history.NotifyUpdated()
	}
}

// penaltyFailoverDial handles a failed dial: a penalty for a dead path, and one more try through
// the best other member. ok is false when there was no other try or it failed too; the caller
// then returns the first error. Upstream leaves the test result of a member whose dial timed out
// (E.IsClosedOrCanceled); a dead path loses it here.
func (g *URLTestGroup) penaltyFailoverDial(ctx context.Context, network string, destination M.Socksaddr, failed adapter.Outbound, dialErr error) (conn net.Conn, ok bool) {
	if !isPathDeadDialError(dialErr) {
		return nil, false
	}
	g.history.DeleteURLTestHistory(RealTag(failed, network))
	g.penaltyAdd(failed.Tag())
	g.maybeForceRetest()
	if ctx.Err() != nil { // the time is up: another try would fail at once, and be held against that member
		return nil, false
	}
	fallback := g.fallbackFor(network, failed)
	if fallback == nil {
		return nil, false
	}
	conn, err := fallback.DialContext(ctx, network, destination)
	if err != nil {
		g.logger.Error(E.Cause(err, "fallback dial via ", fallback.Tag()))
		if isPathDeadDialError(err) || !E.IsClosedOrCanceled(err) { // not when the app canceled it
			g.history.DeleteURLTestHistory(RealTag(fallback, network))
		}
		if isPathDeadDialError(err) {
			g.penaltyAdd(fallback.Tag())
			g.maybeForceRetest()
		}
		return nil, false
	}
	g.penaltyReset(fallback.Tag())
	g.moveSelection(network, fallback)
	return conn, true
}

// fallbackFor is the member a failed connection tries next: the best other member with a
// result, or else, when no other member has one (no test answered yet, or the network was down
// at the last one), the next member after failed in the group's order.
func (g *URLTestGroup) fallbackFor(network string, failed adapter.Outbound) adapter.Outbound {
	if best := g.penaltyBest(network, failed); best != nil {
		return best
	}
	start := 0
	for i, detour := range g.outbounds {
		if detour == failed {
			start = i + 1
			break
		}
	}
	for i := range g.outbounds {
		detour := g.outbounds[(start+i)%len(g.outbounds)]
		if detour != failed && common.Contains(detour.Network(), network) {
			return detour
		}
	}
	return nil
}

// penaltyFailoverListen is penaltyFailoverDial for UDP: a packet connection that cannot be opened
// through a dead member is opened through the next one.
func (g *URLTestGroup) penaltyFailoverListen(ctx context.Context, destination M.Socksaddr, failed adapter.Outbound, listenErr error) (conn net.PacketConn, ok bool) {
	if !isPathDeadDialError(listenErr) {
		return nil, false
	}
	g.history.DeleteURLTestHistory(RealTag(failed, N.NetworkUDP))
	g.penaltyAdd(failed.Tag())
	g.maybeForceRetest()
	if ctx.Err() != nil {
		return nil, false
	}
	fallback := g.fallbackFor(N.NetworkUDP, failed)
	if fallback == nil {
		return nil, false
	}
	conn, err := fallback.ListenPacket(ctx, destination)
	if err != nil {
		g.logger.Error(E.Cause(err, "fallback listen via ", fallback.Tag()))
		if isPathDeadDialError(err) {
			g.history.DeleteURLTestHistory(RealTag(fallback, N.NetworkUDP))
			g.penaltyAdd(fallback.Tag())
			g.maybeForceRetest()
		}
		return nil, false
	}
	g.penaltyReset(fallback.Tag())
	g.moveSelection(N.NetworkUDP, fallback)
	return conn, true
}

// maybeForceRetest tests all members at once when every member with history has too many
// penalties, at most every penaltyForcedRetestGap from the end of the last such test.
func (g *URLTestGroup) maybeForceRetest() {
	if !g.penaltyTotal(N.NetworkTCP) {
		return
	}
	if last, _ := g.lastForcedRetest.Load().(time.Time); !last.IsZero() && time.Since(last) < penaltyForcedRetestGap {
		return
	}
	if !g.forcedRetestRunning.CompareAndSwap(false, true) {
		return
	}
	g.logger.Warn("all members have failed dials, testing them now")
	go func() {
		defer g.forcedRetestRunning.Store(false)
		g.CheckOutbounds(g.ctx, true)
		g.lastForcedRetest.Store(time.Now())
	}()
}

func (g *URLTestGroup) penaltyTotal(network string) bool {
	var sawCandidate bool
	for _, detour := range g.outbounds {
		if !common.Contains(detour.Network(), network) || g.historyOf(detour, network) == nil {
			continue
		}
		sawCandidate = true
		if g.penaltyOf(detour.Tag()) < penaltyThreshold {
			return false
		}
	}
	return sawCandidate
}

// failoverHeld returns the selected members, TCP first.
func (g *URLTestGroup) failoverHeld() []adapter.Outbound {
	held := make([]adapter.Outbound, 0, 2)
	selectedTCP, selectedUDP := g.selectedOutboundTCP.Load(), g.selectedOutboundUDP.Load()
	if selectedTCP != nil {
		held = append(held, selectedTCP)
	}
	if selectedUDP != nil && selectedUDP != selectedTCP {
		held = append(held, selectedUDP)
	}
	return held
}

// testMembers tests outbounds with every test URL and clears the penalty of each that answered.
func (g *URLTestGroup) testMembers(ctx context.Context, outbounds []adapter.Outbound, force bool) map[string]uint16 {
	result := urlTestOutbounds(ctx, g.outbound, g.history, g.logger, outbounds, g.links, g.interval, force)
	for tag := range result {
		g.penaltyReset(tag)
	}
	return result
}

// failoverCheck is the regular test of a failover group: the selected members only, and all
// members when one of them failed or none is selected yet.
func (g *URLTestGroup) failoverCheck(ctx context.Context) map[string]uint16 {
	held := g.failoverHeld()
	result := make(map[string]uint16)
	if len(held) > 0 {
		result = g.testMembers(ctx, held, true)
		if ctx.Err() != nil {
			return result
		}
		if !g.failoverLost() && !g.failoverDegraded(ctx) {
			return result
		}
	}
	others := make([]adapter.Outbound, 0, len(g.outbounds))
	for _, detour := range g.outbounds {
		if !common.Contains(held, detour) {
			others = append(others, detour)
		}
	}
	for tag, delay := range g.testMembers(ctx, others, false) {
		result[tag] = delay
	}
	return result
}

// failoverDegraded reports whether a selected member is more than degradeRatio times slower than
// the fastest other member of its network, on a second test too, and marks that network so the
// next selection may move.
func (g *URLTestGroup) failoverDegraded(ctx context.Context) bool {
	var degraded bool
	for _, network := range []string{N.NetworkTCP, N.NetworkUDP} {
		current := g.selected(network)
		if current == nil || !g.slowerThanBest(current, network) {
			continue
		}
		g.testMembers(ctx, []adapter.Outbound{current}, true) // one slow test is not enough
		if ctx.Err() != nil {
			return false
		}
		if g.slowerThanBest(current, network) {
			g.degraded.Store(network, struct{}{})
			degraded = true
		}
	}
	return degraded
}

// slowerThanBest reports whether current is more than degradeRatio times slower than the fastest
// other member of network.
func (g *URLTestGroup) slowerThanBest(current adapter.Outbound, network string) bool {
	history := g.historyOf(current, network)
	if history == nil {
		return false
	}
	var best uint16
	for _, detour := range g.outbounds {
		if detour == current || !common.Contains(detour.Network(), network) {
			continue
		}
		if other := g.historyOf(detour, network); other != nil && (best == 0 || other.Delay < best) {
			best = other.Delay
		}
	}
	return best > 0 && float64(history.Delay) > degradeRatio*float64(best)
}

// urlTestLinks tests detour with every link at once; the first that answers gives the delay.
func urlTestLinks(ctx context.Context, links []string, detour adapter.Outbound) (uint16, error) {
	if len(links) <= 1 {
		var link string
		if len(links) == 1 {
			link = links[0]
		}
		return urltest.URLTest(ctx, link, detour)
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	results := make(chan urlTestResult, len(links))
	for _, link := range links {
		go func() {
			delay, err := urltest.URLTest(ctx, link, detour)
			results <- urlTestResult{delay, err}
		}()
	}
	var errs []error
	for range links {
		result := <-results
		if result.err == nil {
			return result.delay, nil
		}
		errs = append(errs, result.err)
	}
	return 0, E.Errors(errs...)
}

// testLinks joins url and urls without repeats; an empty result tests the default URL.
func testLinks(link string, links []string) []string {
	var result []string
	for _, candidate := range append([]string{link}, links...) {
		if candidate != "" && !common.Contains(result, candidate) {
			result = append(result, candidate)
		}
	}
	if len(result) == 0 {
		return []string{""}
	}
	return result
}

// signalSelection tells monitoring that the group moved to another member, as a selector does:
// what follows the group (a tunnel through it, the app's list) learns it at once, not at the next
// monitoring test.
func (g *URLTestGroup) signalSelection() {
	if mon := monitoring.Get(g.ctx); mon != nil && g.tag != "" {
		if err := mon.SignalChange(g.tag); err != nil {
			g.logger.Debug("signal selection change: ", err)
		}
	}
}
