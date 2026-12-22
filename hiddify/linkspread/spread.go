// Package linkspread spreads the TCP connections of the proxy over the device's internet links
// (Wi-Fi, mobile data, Ethernet, ...): network_strategy "spread". Each connection stays on the one
// link it was opened on; many connections together use the bandwidth of all of them.
package linkspread

import (
	"context"
	"net"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	// penaltyMin and penaltyMax bound how long a link comes last for a server it failed to reach:
	// the first failure costs penaltyMin, each one after it twice as long.
	penaltyMin = time.Minute
	penaltyMax = 10 * time.Minute
	// silentAfter is how long a connection waits in vain for the first byte of its server before its
	// end counts against its link. A shorter one says nothing: its user may just have given up.
	silentAfter = 3 * time.Second
	// failuresMax bounds the failures kept; the ones served are dropped when it is reached.
	failuresMax = 1024
)

// Link is an internet link of the device.
type Link struct {
	Name  string
	Index int
	// Default is the link the system uses by default.
	Default bool
	// IPv4 and IPv6 tell the families the link reaches the internet with.
	IPv4 bool
	IPv6 bool
}

type failureKey struct {
	link   int
	server M.Socksaddr
}

type failure struct {
	until   time.Time
	penalty time.Duration
}

// Pool shares the links between all dialers of a box.
type Pool struct {
	access   sync.Mutex
	active   map[int]int // connections open or being opened, by link
	conns    map[*Conn]struct{}
	failures map[failureKey]*failure
	next     int
	now      func() time.Time
}

func NewPool() *Pool {
	return &Pool{
		active:   make(map[int]int),
		conns:    make(map[*Conn]struct{}),
		failures: make(map[failureKey]*failure),
		now:      time.Now,
	}
}

// take picks the link for the next try, not one of tried, and counts a connection on it. The links
// that lately failed to reach the server come last, the default one first among them. Of the others
// the one with the fewest connections is taken: connections end sooner on a fast link, so it gets
// more of them.
func (p *Pool) take(links []Link, server M.Socksaddr, tried map[int]bool) (Link, bool) {
	p.access.Lock()
	defer p.access.Unlock()
	now := p.now()
	p.next++
	var (
		best       Link
		bestFailed bool
		found      bool
	)
	for i := range links {
		link := links[(p.next+i)%len(links)]
		if tried[link.Index] {
			continue
		}
		record := p.failures[failureKey{link.Index, server}]
		failed := record != nil && now.Before(record.until)
		var better bool
		switch {
		case !found:
			better = true
		case failed != bestFailed:
			better = !failed
		case failed && link.Default != best.Default:
			better = link.Default
		default:
			better = p.active[link.Index] < p.active[best.Index]
		}
		if better {
			best, bestFailed, found = link, failed, true
		}
	}
	if found {
		p.active[best.Index]++
	}
	return best, found
}

func (p *Pool) release(link int) {
	p.access.Lock()
	defer p.access.Unlock()
	p.releaseLocked(link)
}

func (p *Pool) releaseLocked(link int) {
	if p.active[link] <= 1 {
		delete(p.active, link)
	} else {
		p.active[link]--
	}
}

func (p *Pool) failed(link int, server M.Socksaddr) {
	p.access.Lock()
	defer p.access.Unlock()
	now := p.now()
	key := failureKey{link, server}
	record := p.failures[key]
	if record == nil {
		if len(p.failures) >= failuresMax {
			for other, it := range p.failures {
				if now.After(it.until) {
					delete(p.failures, other)
				}
			}
			if len(p.failures) >= failuresMax {
				return
			}
		}
		record = &failure{}
		p.failures[key] = record
	} else if now.Before(record.until) {
		return // connections opened together fail together: one failure
	}
	record.penalty = min(max(record.penalty*2, penaltyMin), penaltyMax)
	record.until = now.Add(record.penalty)
}

func (p *Pool) reached(link int, server M.Socksaddr) {
	p.access.Lock()
	defer p.access.Unlock()
	delete(p.failures, failureKey{link, server})
}

// Dial opens a connection to server over one of links. When it has not opened within delay, or
// failed, the next link is tried beside it, and the first to open wins.
func (p *Pool) Dial(ctx context.Context, links []Link, server M.Socksaddr, delay time.Duration, dial func(ctx context.Context, link Link) (net.Conn, error)) (net.Conn, error) {
	if len(links) == 0 {
		return nil, E.New("no available network interface")
	}
	if delay <= 0 {
		delay = N.DefaultFallbackDelay
	}
	type result struct {
		link Link
		conn net.Conn
		err  error
	}
	// The tries left behind by the winner go on, to learn whether their links reach the server:
	// callers cancel ctx as soon as they have their connection.
	dialCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	results := make(chan result, len(links))
	tried := make(map[int]bool, len(links))
	pending := 0
	start := func() bool {
		link, found := p.take(links, server, tried)
		if !found {
			return false
		}
		tried[link.Index] = true
		pending++
		go func() {
			conn, err := dial(dialCtx, link)
			results <- result{link, conn, err}
		}()
		return true
	}
	// drain ends the tries still pending; judge holds their failures against their links.
	drain := func(pending int, judge bool) {
		defer cancel()
		for range pending {
			res := <-results
			p.release(res.link.Index)
			if res.err == nil {
				res.conn.Close()
			} else if judge {
				p.failed(res.link.Index, server)
			}
		}
	}
	start()
	timer := time.NewTimer(delay)
	defer timer.Stop()
	var (
		failedLinks []int
		errors      []error
	)
	for {
		select {
		case <-ctx.Done():
			cancel()
			go drain(pending, false)
			return nil, ctx.Err()
		case <-timer.C:
			if start() {
				timer.Reset(delay)
			}
		case res := <-results:
			pending--
			if res.err == nil {
				// another link reaches the server, so the failures are the links' own
				for _, link := range failedLinks {
					p.failed(link, server)
				}
				go drain(pending, true)
				return p.track(res.conn, res.link.Index, server), nil
			}
			p.release(res.link.Index)
			failedLinks = append(failedLinks, res.link.Index)
			errors = append(errors, res.err)
			if start() {
				timer.Reset(delay)
			} else if pending == 0 {
				cancel()
				return nil, E.Errors(errors...)
			}
		}
	}
}

func (p *Pool) track(conn net.Conn, link int, server M.Socksaddr) *Conn {
	tracked := &Conn{Conn: conn, pool: p, link: link, server: server}
	p.access.Lock()
	p.conns[tracked] = struct{}{}
	p.access.Unlock()
	return tracked
}

// LinksChanged closes the connections of the links that are gone, so that their users open new
// ones over another link at once instead of waiting for a timeout.
func (p *Pool) LinksChanged(up func(index int) bool) {
	p.access.Lock()
	var gone []*Conn
	for conn := range p.conns {
		if !up(conn.link) {
			gone = append(gone, conn)
		}
	}
	p.access.Unlock()
	for _, conn := range gone {
		conn.lost.Store(true)
		conn.Close()
	}
}

// Reset forgets what the links reached: they may be other networks now.
func (p *Pool) Reset() {
	if p == nil {
		return
	}
	p.access.Lock()
	defer p.access.Unlock()
	clear(p.failures)
}
