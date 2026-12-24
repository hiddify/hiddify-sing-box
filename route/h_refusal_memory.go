package route

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/sniff"
	C "github.com/sagernet/sing-box/constant"
	N "github.com/sagernet/sing/common/network"
)

// The domain of a QUIC connection that a reject rule refused is remembered for its repeat.
//
// The domain of a QUIC connection is read from its ClientHello, which Chrome sends in two packets.
// Refused, Chrome tries again from the same port with only a part of it. The router saw a new
// connection, waited for the rest, found no domain, and no rule on the domain matched: a blocked site
// opened a second after it was refused. So the router remembers the domain of a refused QUIC
// connection by its source and destination for 30 seconds after its last packet, and a ClientHello
// that is not whole gets it. The rules then decide as they do for any connection to that domain. A
// whole one speaks for itself: another site on the same address, from the same port, is not refused
// for the first.
//
// The idea is from Leadaxe/sing-box-lx, which remembers the refusal itself.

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

type hRefusal struct {
	domain   string
	client   string
	deadline time.Time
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
func (r *Router) hRememberRefusal(key hRefusalKey, metadata *adapter.InboundContext) {
	if metadata.Network != N.NetworkUDP || metadata.Protocol != C.ProtocolQUIC || metadata.Domain == "" ||
		!key.source.IsValid() || !key.destination.IsValid() {
		return
	}
	r.hRefusals.add(key, hRefusal{domain: metadata.Domain, client: metadata.Client}, time.Now())
}

// hRefusedBefore says whether metadata repeats a refused connection. PreMatch leaves such a one to
// the full pass, which can wait for the rest of its ClientHello.
func (r *Router) hRefusedBefore(key hRefusalKey, metadata *adapter.InboundContext) bool {
	if metadata.Network != N.NetworkUDP {
		return false
	}
	_, refused := r.hRefusals.find(key, time.Now())
	return refused
}

// hRecallDomain is called after a sniff. It gives a QUIC connection whose ClientHello did not come
// whole the domain of the one refused before it.
func (r *Router) hRecallDomain(ctx context.Context, key hRefusalKey, metadata *adapter.InboundContext) {
	if metadata.Network != N.NetworkUDP || metadata.Protocol != C.ProtocolQUIC || !errors.Is(metadata.SniffError, sniff.ErrNeedMoreData) {
		return
	}
	refusal, refused := r.hRefusals.find(key, time.Now())
	if !refused {
		return
	}
	metadata.Domain, metadata.Client = refusal.domain, refusal.client
	r.logger.DebugContext(ctx, "part of a QUIC client hello after a refusal, domain: ", refusal.domain)
}
