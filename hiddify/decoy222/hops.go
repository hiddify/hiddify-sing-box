// Ported from patterniha/Xray-core's "Decoy222" dialMode
// (https://github.com/patterniha/Xray-core, transport/internet/decoy at abed16e3d026, Mozilla Public
// License 2.0). Changes: the logs go through
// sing-box's logger.

package decoy222

import (
	"strings"
	"sync"
	"time"

	"net"
)

const (
	ttlLifetime    = 6 * time.Hour
	ttlRetry       = 30 * time.Second
	ttlNearest     = 4
	ttlMargin      = 2
	ttlMaxMargin   = 8
	ttlFailLimit   = 2
	ttlStrikeLimit = 2
	// a search takes 5 s on a slow line
	ttlWait = 6 * time.Second
	// searches at a time: some lines drop the SYNs above a budget of about 150
	ttlSearches = 6
)

type ttlEntry struct {
	hop, margin, fails, strikes int
	// guessed: taken from another server or only checked, not searched for
	guessed bool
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
	// the last hop measured, for each network of servers and for each local address
	nets  map[string]netHop
	now   func() time.Time
	wait  time.Duration
	slots chan struct{}
}

type netHop struct {
	hop int
	at  time.Time
}

// netOf returns the local address and the network of the server.
func netOf(key string) (local, network string) {
	local, remote, found := strings.Cut(key, ">")
	host, _, err := net.SplitHostPort(remote)
	ip := net.ParseIP(host)
	if !found || err != nil || ip == nil {
		return local, ""
	}
	bits, size := 24, 32
	if ip.To4() == nil {
		bits, size = 48, 128
	}
	return local, local + ">" + ip.Mask(net.CIDRMask(bits, size)).String()
}

func newTTLCache() *ttlCache {
	return &ttlCache{nets: map[string]netHop{}, m: map[string]*ttlEntry{}, now: time.Now, wait: ttlWait, slots: make(chan struct{}, ttlSearches)}
}

func ttlKey(local, remote net.Addr) string {
	ip := local.String()
	if a, ok := local.(*net.TCPAddr); ok {
		ip = a.IP.String()
	}
	return ip + ">" + remote.String()
}

// decoyTTL returns the TTL for a decoy, 0 when none is known. measure gets the hop to expect, 0
// when nothing tells.
func (c *ttlCache) decoyTTL(key string, measure func(near int) int) int {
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
		e.gone, e.strikes = [dropKinds]bool{}, 0
	}
	c.m[key] = e
	e.busy = make(chan struct{})
	hop, near := c.search(key, e, measure)
	e.at = c.now()
	e.until, e.guessed = e.at.Add(ttlLifetime), hop == near
	if hop <= 0 {
		// nothing learned, what was known stays
		e.until, e.guessed = e.at.Add(ttlRetry), true
		if hop < 0 {
			// the next connection measures
			e.until = e.at.Add(-1)
		}
		hop = max(e.hop, near)
	}
	if hop != e.hop {
		e.hop, e.margin, e.strikes = hop, ttlMargin, 0
	}
	e.fails = 0
	close(e.busy)
	e.busy = nil
	return e.ttl()
}

// search returns the hop of e's server, 0 when it is not found and -1 when the connection is
// closed, and the hop expected before.
func (c *ttlCache) search(key string, e *ttlEntry, measure func(near int) int) (hop, near int) {
	local, network := netOf(key)
	near, sure := c.expected(e, local, network)
	if !sure {
		c.mu.Unlock()
		slot := false
		select {
		case c.slots <- struct{}{}:
			slot = true
		case <-time.After(c.wait):
		}
		c.mu.Lock()
		// the searches before this one may have told more
		near, sure = c.expected(e, local, network)
		if slot && !sure {
			c.mu.Unlock()
			hop = measure(near)
			c.mu.Lock()
			if hop > 0 {
				c.nets[local] = netHop{hop: hop, at: c.now()}
				if network != "" {
					c.nets[network] = c.nets[local]
				}
			}
		}
		if slot {
			<-c.slots
		}
	}
	if sure {
		hop = near
	}
	return hop, near
}

// expected returns how far the server should be, 0 when nothing tells, and whether that is
// sure enough without a measurement: the servers of one network are equally far.
func (c *ttlCache) expected(e *ttlEntry, local, network string) (hop int, sure bool) {
	switch {
	case e.hop > 0 && e.until.IsZero():
		return 0, false
	case e.hop > 0:
		return e.hop, false
	case c.nets[network].hop > 0:
		return c.nets[network].hop, true
	}
	return c.nets[local].hop, false
}

func (c *ttlCache) prune(now time.Time) {
	for k, e := range c.m {
		if e.busy == nil && now.Sub(e.at) > 2*ttlLifetime {
			delete(c.m, k)
		}
	}
	for k, h := range c.nets {
		if now.Sub(h.at) > ttlLifetime {
			delete(c.nets, k)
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
		e.margin = min(e.hop-d.ttl+1, ttlMaxMargin, e.hop-1)
		e.until = time.Time{}
	}
}

func (c *ttlCache) works(key string, kind dropMode) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e := c.m[key]
	return e == nil || !e.bad[kind] && !e.gone[kind]
}

// failed counts a decoy that got no answer. ttlFailLimit in a row move the TTL one hop nearer
// to the server, or give a drop without a TTL up; the TTL drop is given up once ttlStrikeLimit
// TTLs ended that way (a box that kills flows over a low TTL). The hop is measured afresh unless
// that was just done. It reports whether d was given up.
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
		if e.margin--; e.margin < 1 {
			e.margin = ttlMargin
		}
		if e.guessed || c.now().Sub(e.at) > ttlRetry {
			e.until = time.Time{}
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
