// Ported from patterniha/Xray-core's "Decoy222" dialMode
// (https://github.com/patterniha/Xray-core, transport/internet/decoy at 0ede5d30e090, Mozilla Public
// License 2.0). Changes: the logs go through
// sing-box's logger.

package decoy222

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	ttlLifetime    = 6 * time.Hour
	ttlRetry       = 30 * time.Second
	ttlNearest     = 4
	ttlMargin      = 2
	ttlFailLimit   = 2
	ttlStrikeLimit = 2
	// the decoy goes no farther than this, unless the firewall is: the ways of single connections
	// to one server can differ by 10 hops, and connections made at once often take the same one
	ttlFar = 10
	// a search takes three round trips, on a slow line some seconds
	ttlWait = 10 * time.Second
	// searches at a time: more of them fill a slow uplink, and some lines drop the SYNs above a
	// budget of about 150
	ttlSearches = 8
)

// marginFor is how far the decoy's TTL stays below the hop. far: the firewall is farther than ttlFar
func marginFor(hop int, far bool) int {
	margin := max(ttlMargin, hop/4)
	if !far {
		margin = max(margin, hop-ttlFar)
	}
	return margin
}

type ttlEntry struct {
	hop, margin, fails, strikes int
	// most: a decoy with this TTL reached the server, so one path is not longer
	most int
	// guessed: taken from another port, not measured. near: a TTL of at most ttlFar worked
	guessed, near bool
	// bad: the decoy reached the server. gone: given up after decoys that got no answer
	bad, gone [dropKinds]bool
	at, until time.Time
	busy      chan struct{}
}

func (e *ttlEntry) ttl() int {
	if e.hop < ttlNearest || e.hop-e.margin < 1 {
		return 0
	}
	return e.hop - e.margin
}

type ttlCache struct {
	mu sync.Mutex
	m  map[string]*ttlEntry
	// the last hop measured for each server IP
	hops map[hopKey]lastHop
	// the local addresses from which a decoy had to go farther than ttlFar
	far   map[netip.Addr]bool
	now   func() time.Time
	wait  time.Duration
	slots chan struct{}
}

// hopKey is the IP of a server and the local address it is reached from.
type hopKey struct {
	local, server netip.Addr
}

type lastHop struct {
	hop int
	at  time.Time
}

func hopKeyOf(key string) hopKey {
	local, remote, _ := strings.Cut(key, ">")
	from, _ := netip.ParseAddr(local)
	to, _ := netip.ParseAddrPort(remote)
	return hopKey{from, to.Addr()}
}

func newTTLCache() *ttlCache {
	return &ttlCache{hops: map[hopKey]lastHop{}, far: map[netip.Addr]bool{}, m: map[string]*ttlEntry{}, now: time.Now, wait: ttlWait, slots: make(chan struct{}, ttlSearches)}
}

func ttlKey(local, remote net.Addr) string {
	ip := local.String()
	if a, ok := local.(*net.TCPAddr); ok {
		ip = a.IP.String()
	}
	return ip + ">" + remote.String()
}

// decoyTTL returns the TTL for a decoy, 0 when none is known.
func (c *ttlCache) decoyTTL(key string, measure func() int) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[key]
	for e != nil && e.busy != nil {
		busy, late := e.busy, false
		c.mu.Unlock()
		select {
		case <-busy:
		case <-time.After(c.wait):
			late = true
		}
		c.mu.Lock()
		if late {
			return e.ttl()
		}
	}
	now := c.now()
	if e != nil && !now.After(e.until) {
		return e.ttl()
	}
	c.prune(now)
	if e == nil {
		e = &ttlEntry{margin: ttlMargin}
	} else if now.Sub(e.at) >= ttlLifetime {
		// a drop given up gets another try
		e.gone, e.strikes, e.most, e.near = [dropKinds]bool{}, 0, 0, false
	}
	c.m[key] = e
	e.busy = make(chan struct{})
	hop := c.search(key, e, measure)
	e.until = e.at.Add(ttlLifetime)
	if hop <= 0 {
		// nothing learned, what was known stays
		e.until, e.guessed = e.at.Add(ttlRetry), true
		if hop < 0 {
			// the next connection measures
			e.until = e.at.Add(-1)
		}
		hop = e.hop
	}
	if hop != e.hop {
		e.hop, e.margin = hop, marginFor(hop, c.far[hopKeyOf(key).local])
		if e.strikes > 0 {
			// a lower one got no answer
			e.margin = ttlMargin
		}
	}
	e.fails = 0
	close(e.busy)
	e.busy = nil
	return e.ttl()
}

// search returns the hop of e's server, 0 when it is not found and -1 when the connection is
// closed. e.at becomes the time of the measurement. Only another port of the same IP takes a hop
// over: even two IPs of one network can have different routes.
func (c *ttlCache) search(key string, e *ttlEntry, measure func() int) (hop int) {
	server := hopKeyOf(key)
	known := func() bool { return e.hop == 0 && c.hops[server].hop > 0 }
	if !known() {
		c.mu.Unlock()
		slot := false
		select {
		case c.slots <- struct{}{}:
			slot = true
		case <-time.After(c.wait):
		}
		c.mu.Lock()
		// the searches before this one may have told
		if slot && !known() {
			c.mu.Unlock()
			hop = measure()
			c.mu.Lock()
			if hop > 0 {
				if e.most > 0 {
					hop = min(hop, e.most)
				}
				c.hops[server] = lastHop{hop: hop, at: c.now()}
			}
		}
		if slot {
			<-c.slots
		}
	}
	e.at = c.now()
	if e.guessed = hop == 0 && known(); e.guessed {
		hop, e.at = c.hops[server].hop, c.hops[server].at
	}
	return hop
}

func (c *ttlCache) prune(now time.Time) {
	for k, e := range c.m {
		if e.busy == nil && now.Sub(e.at) > 2*ttlLifetime {
			delete(c.m, k)
		}
	}
	for k, h := range c.hops {
		if now.Sub(h.at) > ttlLifetime {
			delete(c.hops, k)
		}
	}
}

func (c *ttlCache) settled(key string) *ttlEntry {
	if e := c.m[key]; e != nil && e.busy == nil {
		return e
	}
	return nil
}

// reached: the decoy got to the server. The TTL goes down and the hop is measured afresh.
func (c *ttlCache) reached(key string, d decoyDrop) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.settled(key)
	switch {
	case e == nil:
	case d.kind != dropTTL:
		e.bad[d.kind] = true
	case d.ttl <= e.ttl():
		if d.ttl > ttlFar {
			delete(c.far, hopKeyOf(key).local)
		}
		e.hop, e.margin, e.most, e.strikes = d.ttl, marginFor(d.ttl, false), d.ttl, 0
		e.until = time.Time{}
		delete(c.hops, hopKeyOf(key))
	}
}

func (c *ttlCache) works(key string, kind dropMode) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[key]
	return e == nil || !e.bad[kind] && !e.gone[kind]
}

// failed counts a decoy that got no answer. ttlFailLimit in a row move the TTL nearer to the
// server, or give a drop without a TTL up; the TTL drop is given up once ttlStrikeLimit TTLs
// ended that way (a box that kills flows over a low TTL). The hop is measured afresh, without
// what reached told, unless that was just done. It reports whether d was given up.
func (c *ttlCache) failed(key string, d decoyDrop) (gaveUp bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.settled(key)
	if e == nil || d.kind == dropTTL && d.ttl != e.ttl() {
		return false
	}
	if e.fails++; e.fails < ttlFailLimit {
		return false
	}
	e.fails = 0
	if d.kind == dropTTL {
		// always another TTL: the connections of one burst fail together and count once
		if e.margin != ttlMargin {
			e.margin = ttlMargin
		} else {
			e.margin--
		}
		if e.guessed || e.most > 0 || c.now().Sub(e.at) > ttlRetry {
			e.most, e.until = 0, time.Time{}
		}
		if e.strikes++; e.strikes < ttlStrikeLimit {
			return false
		}
		e.strikes = 0
	}
	e.gone[d.kind] = true
	return true
}

func (c *ttlCache) worked(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.settled(key); e != nil {
		if e.ttl() <= ttlFar {
			e.near = true
		} else if e.strikes > 0 && !e.near {
			c.far[hopKeyOf(key).local] = true
		}
		e.fails, e.strikes = 0, 0
	}
}

// forgive: every drop was given up here, so the cause was likely not the drop.
func (c *ttlCache) forgive(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e := c.m[key]; e != nil {
		e.gone, e.strikes = [dropKinds]bool{}, 0
	}
}
