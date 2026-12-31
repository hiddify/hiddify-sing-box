package dns

import (
	"context"
	"errors"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/service"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

type hLookupRecorder struct{ failed, routes []string }

func (r *hLookupRecorder) ObserveDial(string, string, error) {}
func (r *hLookupRecorder) ObserveRoute(name string, outbound string) {
	r.routes = append(r.routes, name+" "+outbound)
}

func (r *hLookupRecorder) ObserveLookupFailure(outbound string, name string, _ error) {
	r.failed = append(r.failed, outbound+" "+name)
}

// hLookupTransport answers with response and err; detour is the outbound it goes through.
type hLookupTransport struct {
	TransportAdapter
	response *dns.Msg
	err      error
}

func newHLookupTransport(transportType string, tag string, detour string, servers ...string) *hLookupTransport {
	t := &hLookupTransport{TransportAdapter: NewTransportAdapter(transportType, tag, servers), err: errors.New("no answer")}
	if detour != "" {
		t.references = []string{detour}
	}
	return t
}

func (t *hLookupTransport) Start(adapter.StartStage, *adapter.Scope) error { return nil }
func (t *hLookupTransport) Close() error                                   { return nil }
func (t *hLookupTransport) Reset()                                         {}
func (t *hLookupTransport) Exchange(context.Context, *dns.Msg) (*dns.Msg, error) {
	return t.response, t.err
}

func (t *hLookupTransport) ExchangeAsync(ctx context.Context, message *dns.Msg, callback func(*dns.Msg, error)) {
	callback(t.Exchange(ctx, message))
}

type hLookupTransports struct {
	adapter.DNSTransportManager
	byTag map[string]adapter.DNSTransport
}

func (m *hLookupTransports) Transport(tag string) (adapter.DNSTransport, bool) {
	t, loaded := m.byTag[tag]
	return t, loaded
}

// A name that got no answer is told with the outbound its DNS server is reached through, that of a
// group's servers if they share one. An answer that the name does not exist is an answer, and a
// server reached without an outbound says nothing of one.
func TestH_ALookupWithoutAnAnswerIsTold(t *testing.T) {
	manager := &hLookupTransports{byTag: map[string]adapter.DNSTransport{
		"a":      newHLookupTransport(C.DNSTypeUDP, "a", "select"),
		"b":      newHLookupTransport(C.DNSTypeTCP, "b", "select"),
		"direct": newHLookupTransport(C.DNSTypeUDP, "direct", ""),
	}}
	recorder := &hLookupRecorder{}
	ctx := service.ContextWithDefaultRegistry(context.Background())
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, manager)
	ctx = service.ContextWith[adapter.DialObserver](ctx, recorder)
	client := NewClient(ClientOptions{Context: ctx, DisableCache: true})
	client.Start()
	ask := func(transport adapter.DNSTransport, question uint16) []string {
		recorder.failed = nil
		message := new(dns.Msg)
		message.SetQuestion("site.example.", question)
		_, _ = client.Exchange(ctx, transport, message, adapter.DNSQueryOptions{}, nil)
		return recorder.failed
	}
	told := []string{"select site.example"}
	require.Equal(t, told, ask(manager.byTag["a"], dns.TypeA))
	require.Equal(t, told, ask(newHLookupTransport(C.DNSTypeGroup, "group", "", "a", "b"), dns.TypeAAAA))
	require.Empty(t, ask(manager.byTag["a"], dns.TypePTR), "no site")
	require.Empty(t, ask(manager.byTag["direct"], dns.TypeA))
	require.Empty(t, ask(newHLookupTransport(C.DNSTypeGroup, "group", "", "a", "direct"), dns.TypeA), "no outbound they share")
	missing := newHLookupTransport(C.DNSTypeUDP, "missing", "select")
	missing.err = RcodeNameError
	require.Empty(t, ask(missing, dns.TypeA), "an answer")
}

// hSiteRouter sends private.example to "primary" for the inbound "tun", rejects blocked.example, and
// sends the rest to "select".
type hSiteRouter struct{ adapter.Router }

func (hSiteRouter) SiteOutbound(site string, from *adapter.InboundContext) (string, bool) {
	switch {
	case site == "blocked.example":
		return "", false
	case site == "private.example" && from != nil && from.Inbound == "tun":
		return "primary", true
	}
	return "select", true
}

// The site whose name was not resolved is told with the outbound that the route rules would send its
// connection to, for the one who asked; nothing is told of one they reject.
func TestH_ALookupIsToldWithTheRouteOfTheSite(t *testing.T) {
	recorder := &hLookupRecorder{}
	ctx := service.ContextWithDefaultRegistry(context.Background())
	ctx = service.ContextWith[adapter.DialObserver](ctx, recorder)
	ctx = service.ContextWith[adapter.Router](ctx, hSiteRouter{})
	client := NewClient(ClientOptions{Context: ctx, DisableCache: true})
	client.Start()
	ctx = adapter.WithContext(ctx, &adapter.InboundContext{Inbound: "tun"})
	for _, name := range []string{"site.example.", "private.example.", "blocked.example."} {
		message := new(dns.Msg)
		message.SetQuestion(name, dns.TypeA)
		_, _ = client.Exchange(ctx, newHLookupTransport(C.DNSTypeUDP, "remote", "select"), message, adapter.DNSQueryOptions{}, nil)
	}
	require.Equal(t, []string{"site.example select", "private.example primary"}, recorder.routes)
	require.Equal(t, []string{"select site.example", "select private.example"}, recorder.failed)
}
