package transport

import (
	"context"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/hiddify/rating"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
)

// defaultSequentialMemberFloor is the least a server is waited for when the query's time is
// shared among the servers still to ask.
const defaultSequentialMemberFloor = 2 * time.Second

// groupSequential keeps what the sequential mode learnt: a score per server (a rating.Score),
// which orders the servers, highest first. A server that answers gains a point and is at least 1 after it, so one
// answer puts a server that kept failing ahead of every server that did not answer; a server
// that failed loses a point, but only when another server answered that query, as a query no
// server answers says more about the network than about the servers, and only when its detour
// was ready, as a server cannot answer through an outbound that is not. Each server also gets a
// bounded share of the query's time, so one that hangs cannot spend the whole of it: before, a
// TCP server whose port was black-holed took the full DNS timeout and the query failed without
// the servers behind it ever being asked.
//
// The servers in lastResort are left out of it: they come after all the others whatever happened, and
// what they answer is not kept long (keepLastResort).
type groupSequential struct {
	memberTimeout time.Duration
	lastResort    []string
	lastResortTTL time.Duration
	detourDials   sync.Map // server tag -> *dialer.DetourDials, of all queries

	scores     rating.Table[string]
	generation atomic.Uint32 // counts the resets: a query of the network before teaches nothing
}

func newGroupSequential(options option.GroupDNSServerOptions) *groupSequential {
	ttl := time.Duration(options.LastResortTTL)
	if ttl <= 0 {
		ttl = defaultLastResortTTL
	}
	return &groupSequential{
		memberTimeout: time.Duration(options.MemberTimeout),
		lastResort:    options.LastResort,
		lastResortTTL: ttl,
	}
}

// defaultLastResortTTL is how long an answer of a last resort server is kept: long enough that a network
// where only that server works does not ask the silent ones for every connection, short enough that a
// wrong answer (a login page's, a filter's) goes by itself.
const defaultLastResortTTL = 5 * time.Minute

func checkLastResort(options option.GroupDNSServerOptions) error {
	if len(options.LastResort) == 0 {
		return nil
	}
	if options.Mode != C.DNSGroupModeSequential {
		return E.New("last_resort needs the group mode ", C.DNSGroupModeSequential)
	}
	for _, tag := range options.LastResort {
		if !slices.Contains(options.Servers, tag) {
			return E.New("last_resort server is not one of the group's servers: ", tag)
		}
	}
	return nil
}

func (s *groupSequential) isLastResort(tag string) bool {
	return slices.Contains(s.lastResort, tag)
}

// keepLastResort bounds how long the answer to the query of ctx is kept when it is one of a last resort
// server, tag. An answer without an address too: that is a wrong one's other form.
func (s *groupSequential) keepLastResort(ctx context.Context, tag string, outcome groupOutcome) {
	if outcome != groupFailed && s.isLastResort(tag) {
		dns.KeepAnswerFor(ctx, s.lastResortTTL)
	}
}

func (s *groupSequential) reset() {
	s.generation.Add(1)
	s.scores.Reset()
}

// order is the servers to ask, in order: the highest score first, servers with the same score as
// listed, so every server is still asked when the ones before it fail. The order is not drawn at
// random (rating.Order): each server asked in vain delays the answer.
func (s *groupSequential) order(tags []string) []string {
	sorted := s.scores.Sort(tags)
	if len(s.lastResort) == 0 {
		return sorted
	}
	order := make([]string, 0, len(sorted))
	for _, last := range []bool{false, true} {
		for _, tag := range sorted {
			if s.isLastResort(tag) == last {
				order = append(order, tag)
			}
		}
	}
	return order
}

// record scores a query: answered is the server whose answer was used, "" when none answered;
// failed are the servers that failed before it; passedOver tells that a server ranked ahead of
// answered was not asked because its detour was not ready. Then answered gains nothing: it only
// answered because the better server could not be asked, and a point would rank it ahead of that
// server for good once the detour is ready (WARP connecting at start kept a fallback ahead of the
// user's own DNS server until the network changed). The failed servers still lose their point.
// Servers that answered without an address do not move.
func (s *groupSequential) record(answered string, failed []string, passedOver bool) {
	if answered == "" || s.isLastResort(answered) {
		return
	}
	if passedOver {
		for _, tag := range failed {
			if tag != answered {
				s.scores.Add(tag, -1)
			}
		}
		return
	}
	s.scores.Settle(answered, failed)
}

// detourReady reports whether the outbounds and endpoints a server goes through are ready, and
// for a group the outbound it uses now (outboundReady). A
// server whose detour is not ready yet, such as WARP still connecting or Psiphon without a
// tunnel, is not asked, and when it fails because its detour went down during the query, it
// loses no point. //H
func (t *GroupTransport) detourReady(transportManager adapter.DNSTransportManager, tag string) bool {
	transport, loaded := transportManager.Transport(tag)
	if !loaded {
		return true
	}
	referrer, isReferrer := transport.(adapter.Referrer)
	if !isReferrer {
		return true
	}
	outboundManager := service.FromContext[adapter.OutboundManager](t.ctx)
	if outboundManager == nil {
		return true
	}
	network := N.NetworkTCP
	if transport.Type() == C.DNSTypeUDP {
		network = N.NetworkUDP
	}
	detours, _ := referrer.References() // the DNS servers it refers to only resolve its own address
	for _, detour := range detours {
		if !outboundReady(outboundManager, detour, network) {
			return false
		}
	}
	return true
}

// outboundReady reports whether the outbound tag is ready and, for a group (selector, urltest,
// fallback, balancer), whether the outbound it uses now for network is, down to the last group:
// a selector is always ready itself, while the proxy selected in it may still be connecting. A
// group that has not picked one yet counts as ready. //H
func outboundReady(outboundManager adapter.OutboundManager, tag string, network string) bool {
	outbound, loaded := outboundManager.Outbound(tag)
	if !loaded {
		return true
	}
	status, _ := adapter.PathStatus(adapter.GroupPath(outbound, network))
	return status == adapter.StatusReady
}

// score is a server's current score, for tests and the log. //H
func (s *groupSequential) score(tag string) int {
	return int(s.scores.Score(tag))
}

// budget is how long the next server is waited for, with left servers still to ask: member_timeout
// when set, else the time left shared among them, at least the floor; never past the deadline.
func (s *groupSequential) budget(ctx context.Context, left int) time.Duration {
	remaining := timeLeft(ctx)
	budget := s.memberTimeout
	if budget <= 0 {
		budget = max(remaining/time.Duration(max(left, 1)), defaultSequentialMemberFloor)
	}
	return min(budget, remaining)
}

// timeLeft is how long the query of ctx may still take.
func timeLeft(ctx context.Context) time.Duration {
	if deadline, loaded := ctx.Deadline(); loaded {
		return time.Until(deadline)
	}
	return C.DNSTimeout
}

func (t *GroupTransport) exchangeSequential(ctx context.Context, transportManager adapter.DNSTransportManager, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	collector := groupCollector{transport: t}
	// a server whose detour is not ready is not asked: it would only fail, or hang for its share
	var order []string
	// passedOver[i]: a server ranked ahead of order[i] was not asked, so order[i] gains no point
	var passedOver []bool
	skipped := false
	for _, tag := range t.sequential.order(t.serverTags) {
		if t.detourReady(transportManager, tag) {
			order = append(order, tag)
			passedOver = append(passedOver, skipped)
		} else {
			skipped = true
		}
	}
	if len(order) == 0 {
		callback(nil, E.New("no DNS server of ", t.Tag(), " has a ready detour"))
		return
	}
	generation := t.sequential.generation.Load()
	query := sequentialQuery{group: t, transportManager: transportManager, order: order, passedOver: passedOver, message: message}
	query.results = make(chan sequentialResult, len(order))
	// what the query taught is scored before its answer is given when it is known by then, and
	// once the servers still asked have ended otherwise
	finish := func(answer func()) {
		if query.pending() {
			go query.learn(generation)
		} else {
			query.learn(generation)
		}
		answer()
	}
	hedge := time.NewTimer(0)
	defer hedge.Stop()
	var connecting <-chan struct{} // closes when the detour of the server asked is connected
	for len(query.asked) < len(order) || query.running > 0 {
		var next <-chan time.Time
		if len(query.asked) < len(order) {
			next = hedge.C
		}
		select {
		case <-ctx.Done():
			finish(func() { t.finishCanceled(ctx, &collector, callback) })
			return
		case <-next:
			var wait time.Duration
			if connecting, wait = query.connecting(ctx); wait > 0 {
				hedge.Reset(wait)
				continue
			}
			query.ask(ctx)
			hedge.Reset(query.hedgeDelay(ctx))
		case <-connecting:
			connecting = nil
			hedge.Reset(query.hedgeDelay(ctx)) // the server itself is waited for from now on
		case result := <-query.results:
			query.running--
			if result.err != nil && ctx.Err() != nil {
				finish(func() { t.finishCanceled(ctx, &collector, callback) })
				return
			}
			response, outcome := collector.classify(ctx, result.groupResult, false)
			query.settle(result.index, outcome)
			t.sequential.keepLastResort(ctx, result.tag, outcome)
			if outcome == groupAccepted {
				finish(func() { callback(response, nil) })
				return
			}
			if query.running == 0 {
				connecting = nil
				hedge.Reset(0) // nothing to wait for: the next server at once
			}
		}
	}
	finish(func() { callback(collector.finish()) })
}

// sequentialHedgeDelay is how long the servers asked are waited for before the next one is asked
// too. It is above the round trip of a slow proxy, so a server that works is seldom doubled, and
// far below a test's time: with one server at a time a dead address took three waits of two
// seconds (its UDP, TCP and TLS), more than the five a URL test has, so the address behind it was
// never asked and every proxy given by name failed.
const sequentialHedgeDelay = 500 * time.Millisecond

// hedgeDelay is how long the server asked last is waited for: sequentialHedgeDelay, or behind a DNS
// tunnel an even share of the time left, at least the floor. Such a tunnel carries some forty bytes in
// a query, and a TLS hello takes forty queries: half a second apart, one lookup opened up to seven
// connections, five of them with a hello, before the first could answer. The lookups of a phone's apps
// filled the tunnel with these, so none was answered, the group never learnt which server works, and
// nothing else got through either (hiddify-app#3136).
func (q *sequentialQuery) hedgeDelay(ctx context.Context) time.Duration {
	asked := len(q.asked)
	if !q.group.overDNSTunnel(q.detours(q.order[asked-1])) {
		return sequentialHedgeDelay
	}
	return max(timeLeft(ctx)/time.Duration(len(q.order)-asked+1), defaultSequentialMemberFloor)
}

type sequentialState uint8

const (
	sequentialAsked    sequentialState = iota
	sequentialAnswered                 // with an answer that can be used
	sequentialEmpty                    // without an address: says nothing
	sequentialFailed
)

type sequentialResult struct {
	groupResult
	index int
}

// sequentialQuery is one query to a sequential group: the servers asked so far, each on its own
// time, and what became of them.
type sequentialQuery struct {
	group            *GroupTransport
	transportManager adapter.DNSTransportManager
	order            []string
	message          *mDNS.Msg
	results          chan sequentialResult
	asked            []sequentialState
	cancels          []context.CancelFunc
	dials            []*dialer.DetourDials
	holdsUntil       []time.Time // until when a server still connecting holds the next one back
	running          int
	passedOver       []bool // by server, see groupSequential.record
}

// ask asks the next server. It has its share of the time, and is not cancelled with the query: how
// it ends is what the group learns, see learn. Behind a DNS tunnel it has all the time left, unless
// member_timeout is set: a share, two seconds of ten, ended the TLS handshake with a DoH server half
// way, and the next lookup began it again.
func (q *sequentialQuery) ask(ctx context.Context) {
	index := len(q.asked)
	tag := q.order[index]
	share := q.group.sequential.budget(ctx, len(q.order)-index)
	timeout := share
	if q.group.sequential.memberTimeout <= 0 && q.group.overDNSTunnel(q.detours(tag)) {
		timeout = timeLeft(ctx)
	}
	q.holdsUntil = append(q.holdsUntil, time.Now().Add(share))
	memberContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	memberContext, dials := dialer.ContextWithDetourDials(memberContext, q.group.sequential.dials(tag))
	q.dials = append(q.dials, dials)
	q.asked = append(q.asked, sequentialAsked)
	q.cancels = append(q.cancels, cancel)
	q.running++
	go func() {
		result := q.group.exchangeOne(memberContext, q.transportManager, tag, q.message)
		if result.err != nil && memberContext.Err() != nil {
			result.err = E.Cause(result.err, "waiting for ", tag)
		}
		cancel()
		q.results <- sequentialResult{result, index}
	}()
}

func (q *sequentialQuery) settle(index int, outcome groupOutcome) {
	switch outcome {
	case groupAccepted:
		q.asked[index] = sequentialAnswered
	case groupFallback:
		q.asked[index] = sequentialEmpty
	case groupFailed:
		q.asked[index] = sequentialFailed
		if !q.group.detourReady(q.transportManager, q.order[index]) { // it went down during the query
			q.asked[index] = sequentialEmpty
		}
	}
}

// winner is the first server, in the order asked, that answered; -1 when none has.
func (q *sequentialQuery) winner() int {
	return slices.Index(q.asked, sequentialAnswered)
}

// pending reports whether a server whose end decides the scores is still asked: one ahead of the
// server that answered, or any while none has.
func (q *sequentialQuery) pending() bool {
	if winner := q.winner(); winner >= 0 {
		return slices.Contains(q.asked[:winner], sequentialAsked)
	}
	return slices.Contains(q.asked, sequentialAsked)
}

// learn scores the query once the servers asked before the one that answered have ended too, after
// the query itself did. One that answers after all was only slow: the server behind it gains
// nothing over it, so the user's own server keeps its place. One that ends silent failed. A query
// that ended first, a test out of time, teaches the group the same way.
func (q *sequentialQuery) learn(generation uint32) {
	winner := q.winner()
	if winner >= 0 {
		for _, cancel := range q.cancels[winner:] {
			cancel() // behind it: of no more use
		}
	}
	collector := groupCollector{transport: q.group}
	for q.pending() {
		result := <-q.results
		_, outcome := collector.classify(q.group.ctx, result.groupResult, false)
		if winner >= 0 && result.index > winner {
			continue
		}
		q.settle(result.index, outcome)
		if outcome == groupAccepted && winner < 0 {
			winner = result.index
		}
	}
	if winner < 0 || q.group.sequential.generation.Load() != generation {
		return // none answered, or it was learnt on another network
	}
	var failed []string
	onlySlow := q.passedOver[winner]
	for index, state := range q.asked[:winner] {
		switch state {
		case sequentialFailed:
			failed = append(failed, q.order[index])
		case sequentialAnswered:
			onlySlow = true
		}
	}
	q.group.sequential.record(q.order[winner], failed, onlySlow)
}

func (s *groupSequential) dials(tag string) *dialer.DetourDials {
	dials, _ := s.detourDials.LoadOrStore(tag, new(dialer.DetourDials))
	return dials.(*dialer.DetourDials)
}

// connecting tells whether a server asked is still being reached through its detour: it returns a
// channel that closes when it is, and how long that is waited for at most, or nil and how much of
// hedgeDelay is left since it was. No server behind an outbound answers before that outbound has
// connected, so asking the next one through the same outbound only adds a handshake. With a proxy far
// away or slow to answer, each lookup opened up to nine connections to the proxy's server at once,
// which some networks block (hiddify-app #3041). A next server with another detour is not held back,
// nor one behind a direct outbound, whose dial hangs on a blocked address of the server itself. The
// wait is bounded by the share of the server asked.
func (q *sequentialQuery) connecting(ctx context.Context) (<-chan struct{}, time.Duration) {
	next := q.detours(q.order[len(q.asked)])
	var wait time.Duration
	for index, state := range q.asked {
		if state != sequentialAsked || !slices.Equal(q.detours(q.order[index]), next) || q.group.dialsDirectly(next) {
			continue
		}
		running, endedAt := q.dials[index].State()
		if running == nil && endedAt.IsZero() {
			// no dial of its own: it may wait for one of another query, on a shared connection
			running, _ = q.group.sequential.dials(q.order[index]).State()
		}
		if running != nil {
			if held := time.Until(q.holdsUntil[index]); held > 0 {
				return running, held
			}
			continue
		}
		if !endedAt.IsZero() {
			wait = max(wait, q.hedgeDelay(ctx)-time.Since(endedAt))
		}
	}
	return nil, wait
}

func (q *sequentialQuery) detours(tag string) []string {
	transport, loaded := q.transportManager.Transport(tag)
	if !loaded {
		return nil
	}
	referrer, isReferrer := transport.(adapter.Referrer)
	if !isReferrer {
		return nil
	}
	detours, _ := referrer.References()
	return detours
}

// dialsDirectly reports whether one of detours uses a direct outbound now.
func (t *GroupTransport) dialsDirectly(detours []string) bool {
	outboundManager := service.FromContext[adapter.OutboundManager](t.ctx)
	if outboundManager == nil {
		return false
	}
	return slices.ContainsFunc(detours, func(detour string) bool {
		outbound, loaded := outboundManager.Outbound(detour)
		if !loaded {
			return false
		}
		path := adapter.GroupPath(outbound, N.NetworkTCP)
		return path[len(path)-1].Type() == C.TypeDirect
	})
}

// overDNSTunnel reports whether one of detours goes over a DNS tunnel now.
func (t *GroupTransport) overDNSTunnel(detours []string) bool {
	outboundManager := service.FromContext[adapter.OutboundManager](t.ctx)
	if outboundManager == nil {
		return false
	}
	return slices.ContainsFunc(detours, func(detour string) bool {
		outbound, loaded := outboundManager.Outbound(detour)
		return loaded && adapter.OverDNSTunnel(outbound, outboundManager.Outbound)
	})
}
