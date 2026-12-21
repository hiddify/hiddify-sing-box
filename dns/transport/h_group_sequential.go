package transport

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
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
type groupSequential struct {
	memberTimeout time.Duration

	scores rating.Table[string]
}

func newGroupSequential(options option.GroupDNSServerOptions) *groupSequential {
	return &groupSequential{
		memberTimeout: time.Duration(options.MemberTimeout),
	}
}

func (s *groupSequential) reset() {
	s.scores.Reset()
}

// order is the servers to ask, in order: the highest score first, servers with the same score as
// listed, so every server is still asked when the ones before it fail. The order is not drawn at
// random (rating.Order): each server asked in vain delays the answer.
func (s *groupSequential) order(tags []string) []string {
	return s.scores.Sort(tags)
}

// record scores a query: answered is the server whose answer was used, "" when none answered;
// failed are the servers that failed before it; passedOver tells that a server ranked ahead of
// answered was not asked because its detour was not ready. Then answered gains nothing: it only
// answered because the better server could not be asked, and a point would rank it ahead of that
// server for good once the detour is ready (WARP connecting at start kept a fallback ahead of the
// user's own DNS server until the network changed). The failed servers still lose their point.
// Servers that answered without an address do not move.
func (s *groupSequential) record(answered string, failed []string, passedOver bool) {
	if answered == "" {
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
	remaining := C.DNSTimeout
	if deadline, loaded := ctx.Deadline(); loaded {
		remaining = time.Until(deadline)
	}
	budget := s.memberTimeout
	if budget <= 0 {
		budget = max(remaining/time.Duration(max(left, 1)), defaultSequentialMemberFloor)
	}
	return min(budget, remaining)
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
	var failed []string
	for i, tag := range order {
		memberContext, cancel := context.WithTimeout(ctx, t.sequential.budget(ctx, len(order)-i))
		result := t.exchangeOne(memberContext, transportManager, tag, message)
		cancel()
		if result.err != nil && ctx.Err() != nil {
			t.finishCanceled(ctx, &collector, callback)
			return
		}
		if result.err != nil && memberContext.Err() != nil {
			result.err = E.Cause(result.err, "waiting for ", tag)
		}
		response, outcome := collector.classify(ctx, result, false)
		switch outcome {
		case groupAccepted:
			t.sequential.record(tag, failed, passedOver[i])
			callback(response, nil)
			return
		case groupFailed:
			if t.detourReady(transportManager, tag) { // it may have gone down during the query
				failed = append(failed, tag)
			}
		}
	}
	callback(collector.finish())
}
