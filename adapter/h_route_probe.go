package adapter

import (
	"context"
	"sync"
)

// RouteProber answers where a connection would go, without opening it: the router walks its
// rules for the metadata as it does for a real connection, but has no connection to sniff and
// dials nothing. Rule actions that need the traffic (sniff) are skipped; a resolve action does
// its DNS lookup. The router implements it.
type RouteProber interface {
	ProbeRoute(ctx context.Context, metadata InboundContext) RouteProbe
}

// RouteProbe is the outcome of a RouteProber.
type RouteProbe struct {
	// Metadata is the connection's metadata after the rules ran: a fake IP mapped back to its
	// domain, a resolved destination, an overridden address.
	Metadata InboundContext
	// RuleIndex is the index of the final rule in the route rules, -1 when none matched and the
	// connection goes to the final outbound.
	RuleIndex int
	// Rule is the final rule, nil when none matched.
	Rule Rule
	// Outbound is the outbound the route chose, empty when the rule rejects or hijacks DNS.
	Outbound string
	// Chain is the outbound, then what each group in it selects now, down to the one that dials.
	Chain []string
	// Err is why the connection would fail: a reject action, a missing outbound, a group that
	// cannot carry the network.
	Err error
}

// DNSTrace records what the DNS router does for the queries made with its context: the rules
// that matched and the servers it asked. It is for tools that explain a route; the router does
// not change what it does when a trace is present.
type DNSTrace struct {
	access  sync.Mutex
	rules   []DNSTraceRule
	servers []DNSTraceServer
}

// DNSTraceRule is a DNS rule that matched.
type DNSTraceRule struct {
	Index  int
	Rule   string
	Action string
}

// DNSTraceServer is a DNS server that was asked (or whose cache answered).
type DNSTraceServer struct {
	Tag  string
	Type string
}

type dnsTraceKey struct{}

// ContextWithDNSTrace returns a context whose DNS queries are recorded in the returned trace.
func ContextWithDNSTrace(ctx context.Context) (context.Context, *DNSTrace) {
	trace := &DNSTrace{}
	return context.WithValue(ctx, dnsTraceKey{}, trace), trace
}

// DNSTraceFrom returns the trace of the context, nil when there is none.
func DNSTraceFrom(ctx context.Context) *DNSTrace {
	trace, _ := ctx.Value(dnsTraceKey{}).(*DNSTrace)
	return trace
}

// AddRule records a matched DNS rule; a rule matched again (A and AAAA) is kept once.
func (t *DNSTrace) AddRule(index int, rule DNSRule) {
	if t == nil || rule == nil {
		return
	}
	entry := DNSTraceRule{Index: index, Rule: rule.String(), Action: rule.Action().String()}
	t.access.Lock()
	defer t.access.Unlock()
	for _, existing := range t.rules {
		if existing == entry {
			return
		}
	}
	t.rules = append(t.rules, entry)
}

// AddServer records a DNS server that was asked; a server asked again is kept once.
func (t *DNSTrace) AddServer(transport DNSTransport) {
	if t == nil || transport == nil {
		return
	}
	entry := DNSTraceServer{Tag: transport.Tag(), Type: transport.Type()}
	t.access.Lock()
	defer t.access.Unlock()
	for _, existing := range t.servers {
		if existing == entry {
			return
		}
	}
	t.servers = append(t.servers, entry)
}

// Rules returns the matched DNS rules, in the order they matched.
func (t *DNSTrace) Rules() []DNSTraceRule {
	t.access.Lock()
	defer t.access.Unlock()
	return append([]DNSTraceRule(nil), t.rules...)
}

// Servers returns the DNS servers asked, in the order they were asked.
func (t *DNSTrace) Servers() []DNSTraceServer {
	t.access.Lock()
	defer t.access.Unlock()
	return append([]DNSTraceServer(nil), t.servers...)
}
