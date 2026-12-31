//go:build linux || windows

package tcpreset

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-box/hiddify/decoy222"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	maxHops = 30
	// fewer means that something near answers for the server
	minHops = 4

	hopsLifetime = 30 * time.Minute
	hopsRetry    = 5 * time.Second
	// how often failed connections may cause a new measurement
	hopsRenew   = 30 * time.Second
	hopsTimeout = 3 * time.Second
	hopsGrace   = 150 * time.Millisecond
)

// hops is how many hops away a server is from a local address. The connections to
// that server share it.
type hops struct {
	mu       chan struct{} // held while measuring
	count    int
	err      error
	measured time.Time
}

var (
	hopsAccess sync.Mutex
	entries    = map[string]*hops{}
)

// hopsTo returns the entry for the server of route.
func hopsTo(route *resetRoute) *hops {
	key := fmt.Sprint(route.local, " ", route.device, " ", route.remote)
	hopsAccess.Lock()
	defer hopsAccess.Unlock()
	h := entries[key]
	if h == nil {
		if len(entries) > 1000 {
			clear(entries)
		}
		h = &hops{mu: make(chan struct{}, 1)}
		entries[key] = h
	}
	return h
}

// get returns the hops to the server, and measures them with probe if they are not known.
func (h *hops) get(ctx context.Context, probe func(ctx context.Context, ttl int) bool) (int, error) {
	select {
	case h.mu <- struct{}{}:
		defer func() { <-h.mu }()
	case <-ctx.Done():
		return 0, ctx.Err()
	}
	lifetime := hopsLifetime
	if h.err != nil {
		lifetime = hopsRetry
	}
	if h.measured.IsZero() || time.Since(h.measured) >= lifetime {
		hops, err := searchHops(ctx, probe)
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		h.err, h.measured = err, time.Now()
		if err == nil {
			h.count = hops
		}
	}
	if h.count == 0 {
		return 0, h.err
	}
	return h.count, nil // the last known, if it can't be measured now
}

// renew makes the next get measure again, but not all the time.
func (h *hops) renew() {
	select {
	case h.mu <- struct{}{}:
		defer func() { <-h.mu }()
	default:
		return
	}
	if time.Since(h.measured) > hopsRenew {
		h.measured = time.Time{}
	}
}

// probe reports whether a connection with ttl gets to the server.
func probe(ctx context.Context, dialer net.Dialer, remote netip.AddrPort, ttl int) bool {
	dialer = decoy222.ProbeDialer(decoy222.ContextWithProbeTTL(ctx, ttl), dialer)
	conn, err := dialer.DialContext(ctx, "tcp4", remote.String())
	if err != nil {
		return false
	}
	if tcpConn, isTCP := conn.(*net.TCPConn); isTCP {
		tcpConn.SetLinger(0)
	}
	conn.Close()
	return true
}

// searchHops finds the lowest TTL that probe succeeds with: first among the even
// ones, then just below what it has, until nothing lower succeeds.
func searchHops(ctx context.Context, probe func(ctx context.Context, ttl int) bool) (int, error) {
	var even []int
	for ttl := 2; ttl <= maxHops; ttl += 2 {
		even = append(even, ttl)
	}
	hops := lowestTTL(ctx, even, probe)
	if hops == 0 {
		hops = lowestTTL(ctx, even, probe)
	}
	if hops == 0 {
		return 0, E.New("can't measure the hops to the server")
	}
	for hops >= minHops {
		ttls := []int{hops, hops}
		for ttl := hops - 1; ttl >= max(minHops-1, hops-3); ttl-- {
			ttls = append(ttls, ttl, ttl)
		}
		lower := lowestTTL(ctx, ttls, probe)
		if lower == 0 || lower == hops {
			break
		}
		next := hops - 1
		hops = lower
		if lower == next {
			break // the one below had its chance too
		}
	}
	if hops < minHops {
		return 0, E.New("something ", hops, " hops away answers for the server")
	}
	return hops, nil
}

// lowestTTL probes with all ttls at once and returns the lowest that succeeds, or 0.
func lowestTTL(ctx context.Context, ttls []int, probe func(ctx context.Context, ttl int) bool) int {
	ctx, cancel := context.WithTimeout(ctx, hopsTimeout)
	defer cancel()
	start := time.Now()
	results := make(chan int, len(ttls))
	for _, ttl := range ttls {
		go func() {
			if !probe(ctx, ttl) {
				ttl = 0
			}
			results <- ttl
		}()
	}
	lowest := 0
	var late <-chan time.Time
	for range ttls {
		select {
		case ttl := <-results:
			if ttl == 0 {
				continue
			}
			if lowest == 0 {
				// the others take about as long, if they succeed
				late = time.After(max(hopsGrace, time.Since(start)/2))
			}
			if lowest == 0 || ttl < lowest {
				lowest = ttl
			}
		case <-late:
			return lowest
		}
	}
	return lowest
}
