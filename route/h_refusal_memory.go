package route

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	R "github.com/sagernet/sing-box/route/rule"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// A QUIC connection that a reject rule refused stays refused when the browser repeats it.
//
// The domain of a QUIC connection is read from its ClientHello, which Chrome sends in two packets.
// Refused, Chrome tries again from the same port with only a part of it. The router saw a new
// connection, waited for the rest, found no domain, and no rule on the domain matched: a blocked site
// opened a second after it was refused. So the router remembers the source and destination of a
// refused QUIC connection for 30 seconds after its last packet, and gives a repeat the same answer
// before any rule. Another site on the same address, from the same port within that time, is refused
// too; the browser then goes over TCP.
//
// From Leadaxe/sing-box-lx.

const (
	hRefusalLifetime = 30 * time.Second
	hRefusalLimit    = 1024
)

// hRefusalKey is the connection as it came to the router: rules may change its destination.
type hRefusalKey struct {
	inbound     string
	source      netip.AddrPort
	destination netip.AddrPort
}

func hNewRefusalKey(metadata *adapter.InboundContext) hRefusalKey {
	return hRefusalKey{
		inbound:     metadata.Inbound,
		source:      netip.AddrPortFrom(metadata.Source.Addr.Unmap(), metadata.Source.Port),
		destination: netip.AddrPortFrom(metadata.Destination.Addr.Unmap(), metadata.Destination.Port),
	}
}

// hRefusal is the rule that refused and what it knew of the connection.
type hRefusal struct {
	rule        adapter.Rule
	destination M.Socksaddr
	domain      string
	client      string
	processInfo *adapter.ConnectionOwner
	deadline    time.Time
}

// hRefusalMemory is ready as a zero value. It has no timer: old entries go when it is used.
type hRefusalMemory struct {
	size    atomic.Int32 // to ask an empty memory without the lock
	access  sync.Mutex
	entries map[hRefusalKey]hRefusal
	cleaned time.Time
}

func (m *hRefusalMemory) add(key hRefusalKey, refusal hRefusal, now time.Time) {
	m.access.Lock()
	defer m.access.Unlock()
	if m.entries == nil {
		m.entries = make(map[hRefusalKey]hRefusal)
		m.cleaned = now
	}
	_, loaded := m.entries[key]
	full := !loaded && len(m.entries) >= hRefusalLimit
	if full || now.Sub(m.cleaned) > hRefusalLifetime {
		m.clean(now)
		if full && len(m.entries) >= hRefusalLimit {
			m.removeOldest()
		}
	}
	refusal.deadline = now.Add(hRefusalLifetime)
	m.entries[key] = refusal
	m.size.Store(int32(len(m.entries)))
}

// find returns the live refusal of key and keeps it for another lifetime.
func (m *hRefusalMemory) find(key hRefusalKey, now time.Time) (hRefusal, bool) {
	if m.size.Load() == 0 {
		return hRefusal{}, false
	}
	m.access.Lock()
	defer m.access.Unlock()
	if now.Sub(m.cleaned) > hRefusalLifetime {
		m.clean(now)
		m.size.Store(int32(len(m.entries)))
	}
	refusal, loaded := m.entries[key]
	if !loaded || !now.Before(refusal.deadline) {
		return hRefusal{}, false
	}
	refusal.deadline = now.Add(hRefusalLifetime)
	m.entries[key] = refusal
	return refusal, true
}

// clear forgets everything: the rules were replaced, and the new ones may allow what the old refused.
func (m *hRefusalMemory) clear() {
	m.access.Lock()
	defer m.access.Unlock()
	clear(m.entries)
	m.size.Store(0)
}

func (m *hRefusalMemory) clean(now time.Time) {
	for key, refusal := range m.entries {
		if !now.Before(refusal.deadline) {
			delete(m.entries, key)
		}
	}
	m.cleaned = now
}

func (m *hRefusalMemory) removeOldest() {
	var (
		oldest   hRefusalKey
		deadline time.Time
	)
	for key, refusal := range m.entries {
		if deadline.IsZero() || refusal.deadline.Before(deadline) {
			oldest, deadline = key, refusal.deadline
		}
	}
	delete(m.entries, oldest)
}

// hRememberRefusal is told that a reject rule refused the connection key.
func (r *Router) hRememberRefusal(key hRefusalKey, metadata *adapter.InboundContext, rule adapter.Rule) {
	if metadata.Network != N.NetworkUDP || metadata.Protocol != C.ProtocolQUIC || !key.source.IsValid() || !key.destination.IsValid() {
		return
	}
	r.hRefusals.add(key, hRefusal{
		rule:        rule,
		destination: metadata.Destination,
		domain:      metadata.Domain,
		client:      metadata.Client,
		processInfo: metadata.ProcessInfo,
	}, time.Now())
}

// hRefusedBefore says whether metadata repeats a refused connection. PreMatch leaves such a one to
// the full pass: the TUN would keep a verdict of its own for longer than the memory.
func (r *Router) hRefusedBefore(key hRefusalKey, metadata *adapter.InboundContext) bool {
	if metadata.Network != N.NetworkUDP {
		return false
	}
	_, refused := r.hRefusals.find(key, time.Now())
	return refused
}

// hRefuseRepeat is the answer of the rule that refused the connection before, nil for any other one.
func (r *Router) hRefuseRepeat(ctx context.Context, key hRefusalKey, metadata *adapter.InboundContext) error {
	refusal, refused := r.hRefusals.find(key, time.Now())
	if !refused {
		return nil
	}
	action, isReject := refusal.rule.Action().(*R.RuleActionReject)
	if !isReject {
		return nil
	}
	metadata.Protocol, metadata.Domain, metadata.Client = C.ProtocolQUIC, refusal.domain, refusal.client
	metadata.Destination, metadata.ProcessInfo = refusal.destination, refusal.processInfo
	r.logger.DebugContext(ctx, "QUIC connection to ", refusal.domain, " repeated after its refusal, match ", refusal.rule, " => ", action)
	return action.Error(ctx)
}
