package balancer

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	"github.com/sagernet/sing-box/common/interrupt"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// failover_delay: a member whose server went silent held each connection sent to it until its
// handshake timed out, 15 seconds, and then the connection failed, while other members worked: a
// video stopped (hiddify-app #3052). The tests find such a member out, but not within the
// seconds an app waits. So a connection its member did not open within failover_delay, or
// failed to, is opened through the next best member as well, and through the one after it when that
// one does no better: failover_members in all. The first of them that opens carries the
// connection and the others are given up. A member is not given up at failover_delay: on a slow
// network it may still be the first to open.
//
// One connection does not move the selection: the member is tested at once, and its result decides.
// When it happens again and again, see h_set_aside.go; when it happens now and then, h_losses.go.

// defaultFailoverMembers is failover_members when unset: with its own member, two more. When
// three servers do not open a connection, it is the network or the destination.
const defaultFailoverMembers = 3

// errNotOpened is the failure of a member that had not opened a connection when another one did.
var errNotOpened = E.New("did not open the connection before another member did")

// failsOver says whether connections of network through selected are opened with failover: the
// outbounds the router hands more than a plain dial (direct with its network strategies, WARP with
// the address of a packet connection) keep it.
func (s *Balancer) failsOver(selected adapter.Outbound, network string) bool {
	if s.options.FailoverDelay <= 0 {
		return false
	}
	if _, isParallel := selected.(dialer.ParallelNetworkDialer); isParallel {
		return false
	}
	if _, withDestination := selected.(dialer.PacketDialerWithDestination); withDestination && N.NetworkName(network) == N.NetworkUDP {
		return false
	}
	return true
}

func (s *Balancer) failoverMembers() int {
	if s.options.FailoverMembers <= 0 {
		return defaultFailoverMembers
	}
	return s.options.FailoverMembers
}

// failoverMember is the member to try after those tried; nil when none is left that may work. The
// members whose last test, of this run, answered come first, then those that answered in the
// previous run and were not tested yet, then those set aside (h_set_aside.go), then those not tested
// at all: at worst a connection goes to one that may not carry it, and not nowhere. Right after a start
// no member has a result, and the group is on its first one: when its server was down, every connection
// until the first test failed, with working members beside it. A member whose last test failed, and one
// that rests, are not tried. Among equals, one on another server than those
// tried goes before one that shares it, as several proxies of a subscription often do, and
// then the fastest.
func (s *Balancer) failoverMember(tried []adapter.Outbound, network string) adapter.Outbound {
	results := s.results.Load()
	if results == nil {
		return nil
	}
	network = N.NetworkName(network)
	servers := make(map[string]bool, len(tried))
	for _, member := range tried {
		if address := adapter.ServerAddress(s.outbound, member.Tag()); address != "" {
			servers[address] = true
		}
	}
	var best adapter.Outbound
	var bestRank, bestDelay int
	for _, member := range s.availbleOutbounds {
		if common.Contains(tried, member) || !common.Contains(member.Network(), network) {
			continue
		}
		his, rank := results.used[member.Tag()], 0
		switch {
		case answers(his):
		case answered(his): // cached
			rank = 2
		default:
			his = results.all[member.Tag()]
			switch {
			case answers(his):
				rank = 4 // set aside
			case his != nil && his.Delay == 0:
				rank = 6 // not tested yet; one that rests has no result at all
			default:
				continue
			}
		}
		if servers[adapter.ServerAddress(s.outbound, member.Tag())] {
			rank++
		}
		if best == nil || rank < bestRank || rank == bestRank && int(his.Delay) < bestDelay {
			best, bestRank, bestDelay = member, rank, int(his.Delay)
		}
	}
	return best
}

// dialFailed has the member tested at once, unless the connection was canceled: the app or the
// router gave it up, which says nothing of the member.
func (s *Balancer) dialFailed(ctx context.Context, tag string) {
	if s.monitor == nil || errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	s.monitor.InvalidateTest(tag)
}

// logDialError logs why a connection failed; one that was canceled is no error.
func (s *Balancer) logDialError(ctx context.Context, err error) {
	if errors.Is(ctx.Err(), context.Canceled) {
		s.logger.DebugContext(ctx, err)
		return
	}
	s.logger.ErrorContext(ctx, err)
}

// attempt is the outcome of opening a connection through one member.
type attempt[T io.Closer] struct {
	member   adapter.Outbound
	metadata *adapter.InboundContext // its own copy: several attempts run at once
	release  func()                  // leaves its context to the connection it opened
	conn     T
	err      error
}

// memberFailure is a member that did not open a connection in time, or failed to, and why.
type memberFailure struct {
	member adapter.Outbound
	err    error
	at     time.Time     // when it was asked to
	waited time.Duration // until it was given up on, or failed
}

// attemptContext is the context of one attempt: canceled by cancel, and with ctx until release.
// The connection an attempt opened may use its context for longer, so it is not canceled once that
// attempt won; and it is not a child of ctx, which lives as long as the inbound and would keep
// every connection's context until then.
func attemptContext(ctx context.Context) (attemptCtx context.Context, cancel func(), release func()) {
	attemptCtx = context.WithoutCancel(ctx)
	var end context.CancelFunc
	if deadline, hasDeadline := ctx.Deadline(); hasDeadline {
		attemptCtx, end = context.WithDeadline(attemptCtx, deadline)
	} else {
		attemptCtx, end = context.WithCancel(attemptCtx)
	}
	stop := context.AfterFunc(ctx, end)
	return attemptCtx, func() { stop(); end() }, func() { stop() }
}

// openWithFailover opens a connection through first, and through the next members, up to limit in
// all, as each failed or did not open it within failover_delay. The result is of the member that
// opened it, or has first's error when none did. failures are the members that failed or were
// too slow, in the order they were tried, without the one that opened it.
func openWithFailover[T io.Closer](s *Balancer, ctx context.Context, network string, first adapter.Outbound, limit int, open func(ctx context.Context, member adapter.Outbound) (T, error)) (result attempt[T], failures []memberFailure) {
	var (
		outcomes = make(chan attempt[T], limit)
		cancels  = make(map[adapter.Outbound]func(), limit) // of the attempts still running
		tried    []adapter.Outbound                         // the last one is the newest
		askedAt  = make(map[adapter.Outbound]time.Time, limit)
		delay    = s.options.FailoverDelay.Build()
		timer    = time.NewTimer(delay)
	)
	defer timer.Stop()
	start := func(member adapter.Outbound) {
		tried = append(tried, member)
		askedAt[member] = time.Now()
		memberCtx, cancel, release := attemptContext(ctx)
		memberCtx, metadata := adapter.ExtendContext(memberCtx)
		metadata.SetRealOutbound(member.Tag())
		cancels[member] = cancel
		timer.Reset(delay)
		go func() {
			conn, err := open(memberCtx, member)
			outcomes <- attempt[T]{member: member, metadata: metadata, release: release, conn: conn, err: err}
		}()
	}
	// giveUp ends the attempts still running; one that opens all the same is closed
	giveUp := func() {
		for _, cancel := range cancels {
			cancel()
			go func() {
				if late := <-outcomes; late.err == nil {
					late.conn.Close()
				}
			}()
		}
	}
	// failed notes the failure of member and has it tested, once; a real error replaces "too slow"
	failed := func(member adapter.Outbound, err error) {
		for i := range failures {
			if failures[i].member == member {
				failures[i].err = err
				return
			}
		}
		failures = append(failures, memberFailure{member, err, askedAt[member], time.Since(askedAt[member])})
		s.dialFailed(ctx, member.Tag())
	}
	next := func() adapter.Outbound {
		if len(tried) >= limit || ctx.Err() != nil {
			return nil
		}
		return s.failoverMember(tried, network)
	}
	// noneOpened is the result when no member opened it: the error of the first, which was chosen
	noneOpened := func(err error) attempt[T] {
		for _, failure := range failures {
			if failure.member == first {
				err = failure.err
			}
		}
		return attempt[T]{member: first, err: err}
	}

	start(first)
	for {
		select {
		case <-ctx.Done():
			if len(failures) == 0 {
				failed(first, ctx.Err())
			}
			giveUp()
			return noneOpened(ctx.Err()), failures
		case <-timer.C:
			// slow: only a reason to try another one, if there is one
			if other := next(); other != nil {
				slow := tried[len(tried)-1]
				s.logger.InfoContext(ctx, "member ", slow.Tag(), ": connection not opened in ", delay, ", trying ", other.Tag())
				failed(slow, errNotOpened)
				start(other)
			}
		case outcome := <-outcomes:
			cancel := cancels[outcome.member]
			delete(cancels, outcome.member)
			if outcome.err == nil {
				outcome.release()
				giveUp()
				return outcome, common.Filter(failures, func(failure memberFailure) bool { return failure.member != outcome.member })
			}
			cancel() // it failed: frees its context
			failed(outcome.member, outcome.err)
			if outcome.member != first {
				s.logDialError(ctx, E.Cause(outcome.err, "failover through ", outcome.member.Tag()))
			}
			// the newest has its time still, unless it is the one that failed
			if outcome.member == tried[len(tried)-1] || len(cancels) == 0 {
				if other := next(); other != nil {
					s.logger.InfoContext(ctx, "member ", outcome.member.Tag(), ": ", outcome.err, ", trying ", other.Tag())
					start(other)
				}
			}
			if len(cancels) == 0 {
				return noneOpened(outcome.err), failures
			}
		}
	}
}

// noteCarrier notes in the connection's metadata the member that carries it: the leaf, when that
// member is a group itself.
func (a *attempt[T]) noteCarrier(ctx context.Context) {
	if metadata := adapter.ContextFrom(ctx); metadata != nil {
		metadata.SetRealOutbound(a.metadata.GetRealOutbound())
	}
}

// dialWithFailover returns the connection, tracked under the member that opened it, that member,
// and the failures of the others.
func (s *Balancer) dialWithFailover(ctx context.Context, network string, destination M.Socksaddr, first adapter.Outbound, limit int) (conn net.Conn, member adapter.Outbound, failures []memberFailure, err error) {
	result, failures := openWithFailover(s, ctx, network, first, limit, func(ctx context.Context, member adapter.Outbound) (net.Conn, error) {
		return member.DialContext(ctx, network, destination)
	})
	if result.err != nil {
		return nil, nil, failures, result.err
	}
	result.noteCarrier(ctx)
	return s.memberGroup(result.member.Tag()).NewConn(result.conn, interrupt.IsExternalConnectionFromContext(ctx)), result.member, failures, nil
}

// listenWithFailover is dialWithFailover for a packet connection.
func (s *Balancer) listenWithFailover(ctx context.Context, destination M.Socksaddr, first adapter.Outbound, limit int) (conn net.PacketConn, member adapter.Outbound, failures []memberFailure, err error) {
	result, failures := openWithFailover(s, ctx, N.NetworkUDP, first, limit, func(ctx context.Context, member adapter.Outbound) (net.PacketConn, error) {
		return member.ListenPacket(ctx, destination)
	})
	if result.err != nil {
		return nil, nil, failures, result.err
	}
	result.noteCarrier(ctx)
	return s.memberGroup(result.member.Tag()).NewPacketConn(result.conn, interrupt.IsExternalConnectionFromContext(ctx)), result.member, failures, nil
}

// failoverOutbound is the member chosen for one connection of the router, as the connection
// manager sees it: it dials with failover, and is from then on the member that carries the
// connection, so what the manager learns (whether the destination answered) counts for that one.
type failoverOutbound struct {
	adapter.Outbound                  // the member chosen first
	balancer         *Balancer        //
	site             string           // the destination
	route            string           // the outbound the route rules chose for it: this group, or one it is in
	passedOver       adapter.Outbound // the member the strategy chose, when site fails through it (siteMember); or nil

	access  sync.Mutex
	carrier adapter.Outbound
	failed  []adapter.Outbound // the members that did not open what carrier did
	sent    []sentTo           // every member it was sent to, see h_losses.go
}

var _ adapter.AnswerObserver = (*failoverOutbound)(nil)

// newFailoverOutbound is for a connection that chosen, the strategy's member, would carry, and
// that goes to selected.
func (s *Balancer) newFailoverOutbound(chosen, selected adapter.Outbound, metadata *adapter.InboundContext) *failoverOutbound {
	o := &failoverOutbound{Outbound: selected, balancer: s, site: adapter.ObservedSite(metadata), route: metadata.RouteOutbound, carrier: selected}
	if chosen != selected {
		o.passedOver = chosen
	}
	return o
}

func (o *failoverOutbound) current() adapter.Outbound {
	o.access.Lock()
	defer o.access.Unlock()
	return o.carrier
}

func (o *failoverOutbound) Tag() string  { return o.current().Tag() }
func (o *failoverOutbound) Type() string { return o.current().Type() }

// limit is how many members the connection may be tried through: its own only, for a site that
// failed through several of them lately. Every try of it would open connections through three
// servers, and have each tested, for nothing.
func (o *failoverOutbound) limit() int {
	if o.balancer.siteDown(o.site) {
		return 1
	}
	return o.balancer.failoverMembers()
}

func (o *failoverOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	first, at := o.current(), time.Now() // a second dial of the connection (another address) starts with what worked
	conn, member, failures, err := o.balancer.dialWithFailover(ctx, network, destination, first, o.limit())
	o.opened(at, first, member, failures)
	return conn, err
}

func (o *failoverOutbound) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	first, at := o.current(), time.Now()
	conn, member, failures, err := o.balancer.listenWithFailover(ctx, destination, first, o.limit())
	o.opened(at, first, member, failures)
	return conn, err
}

// opened notes how the connection was opened: by member, nil when by none. The failures of the
// members the connection manager does not see are counted here: it reports the one that carries the
// connection, or first when none does. at is when first was asked.
func (o *failoverOutbound) opened(at time.Time, first, member adapter.Outbound, failures []memberFailure) {
	if member != nil {
		o.access.Lock()
		o.carrier = member
		for _, failure := range failures {
			if !common.Contains(o.failed, failure.member) {
				o.failed = append(o.failed, failure.member)
			}
			o.sent = append(o.sent, sentTo{failure.member.Tag(), sentConn{at: failure.at, lost: true, waited: failure.waited}})
			if member != first { // it was asked once the one before it was given up on
				at = failure.at.Add(failure.waited)
			}
		}
		o.sent = append(o.sent, sentTo{member.Tag(), sentConn{at: at}})
		o.access.Unlock()
	}
	if o.balancer.monitor == nil {
		return
	}
	for _, failure := range failures {
		if member != nil || failure.member != first {
			o.balancer.monitor.ObserveRoute(o.site, o.route)
			o.balancer.monitor.ObserveDial(failure.member.Tag(), o.site, failure.err)
		}
	}
}

// ObserveAnswer implements adapter.AnswerObserver: the destination answered through the carrier, so
// the members that did not open the connection failed where another one works.
func (o *failoverOutbound) ObserveAnswer() {
	o.access.Lock()
	carrier, failed, sent := o.carrier, o.failed, o.sent
	o.failed, o.sent = nil, nil // counted once
	o.access.Unlock()
	o.balancer.answeredThrough(carrier.Tag())
	for _, member := range failed {
		if member != carrier {
			o.balancer.outdone(member.Tag(), carrier.Tag(), o.site, false)
		}
	}
	if o.passedOver != nil && o.passedOver != carrier {
		o.balancer.outdone(o.passedOver.Tag(), carrier.Tag(), o.site, true)
	}
	for _, to := range sent {
		o.balancer.noteSent(to.member, to.sentConn)
	}
}
