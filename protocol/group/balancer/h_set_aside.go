package balancer

import (
	"context"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
)

// failover_invalid_after: a member may answer its tests and still fail the apps' connections, one
// small request now and then being less than what they ask of it. Each of them then waits
// for the failover. So the times are counted that a member failed a connection and another member
// carried it, up to the destination's answer. After that many with no connection answered through
// the member itself in between, it is invalid for the group: set aside, taken for failed by the
// strategy, so new connections go elsewhere at once.
//
// What it is not: a verdict on the member. Its open connections stay, as a call may go on through it;
// only a failed test closes them (update). It is tested at once, for that. It comes back when
// a connection is answered through it, when the network changes, and after failover_rest. And it
// is never set aside when no other member works: a doubtful server is better than none.

const (
	// defaultFailoverRest is failover_rest when unset.
	defaultFailoverRest = 10 * time.Minute
	// outdoneGap is the least time between two failures counted for a member: the connections of
	// one page fail together, for one moment without network as for a server that is down.
	outdoneGap = time.Second
)

// memberResults are the results of the last update.
type memberResults struct {
	all  map[string]*adapter.URLTestHistory // as the monitoring has them
	used map[string]*adapter.URLTestHistory // with the members set aside as failed: the strategy's
}

// setAside is which members were outdone, and which are set aside.
type setAside struct {
	access  sync.Mutex
	outdone map[string]*outdoneMember
	until   map[string]time.Time // the members set aside
	changed chan struct{}        // tells the worker, which owns the strategy's results
}

// outdoneMember is a member that failed where another one carried the connection.
type outdoneMember struct {
	count int
	last  time.Time
	sites map[string]bool // the sites passed over it that counted: once each
}

func newSetAside() setAside {
	return setAside{changed: make(chan struct{}, 1)}
}

func (a *setAside) notify() {
	select {
	case a.changed <- struct{}{}:
	default: // told already
	}
}

func (s *Balancer) failoverRest() time.Duration {
	if rest := s.options.FailoverRest.Build(); rest > 0 {
		return rest
	}
	return defaultFailoverRest
}

// outdone counts that a connection member failed was answered through carrier. site is set when
// member was passed over for it, as the site had failed through it before: such a site counts once,
// or one site blocked at the member's exit would set it aside alone.
func (s *Balancer) outdone(member, carrier, site string) {
	limit := s.options.FailoverInvalidAfter
	if limit <= 0 {
		return
	}
	now, rest := time.Now(), s.failoverRest()
	a := &s.aside
	a.access.Lock()
	if until, isAside := a.until[member]; isAside && now.Before(until) {
		a.access.Unlock()
		return
	}
	entry := a.outdone[member]
	if entry == nil || now.Sub(entry.last) > rest { // long ago: another matter
		entry = &outdoneMember{sites: make(map[string]bool)}
		if a.outdone == nil {
			a.outdone = make(map[string]*outdoneMember)
		}
		a.outdone[member] = entry
	}
	if site != "" && entry.sites[site] || entry.count > 0 && now.Sub(entry.last) < outdoneGap {
		a.access.Unlock()
		return
	}
	if site != "" {
		entry.sites[site] = true
	}
	entry.count++
	entry.last = now
	if entry.count < limit {
		a.access.Unlock()
		return
	}
	delete(a.outdone, member)
	if a.until == nil {
		a.until = make(map[string]time.Time)
	}
	a.until[member] = now.Add(rest)
	a.access.Unlock()
	s.logger.Warn("member ", member, " failed ", limit, " times where another one carried the connection, last: ", carrier, ": invalid for ", rest)
	a.notify()
	s.dialFailed(context.Background(), member)
}

// answeredThrough forgets what counted against member: a connection was answered through it.
func (s *Balancer) answeredThrough(member string) {
	a := &s.aside
	a.access.Lock()
	delete(a.outdone, member)
	_, wasAside := a.until[member]
	delete(a.until, member)
	a.access.Unlock()
	if wasAside {
		s.logger.Info("member ", member, " carried a connection again: valid")
		a.notify()
	}
}

// InterfaceUpdated forgets what counted against the members on the old network.
func (s *Balancer) InterfaceUpdated(ctx context.Context) {
	a := &s.aside
	a.access.Lock()
	wasAside := len(a.until) > 0
	a.outdone, a.until = nil, nil
	a.access.Unlock()
	if wasAside {
		a.notify()
	}
}

// membersAside returns the members set aside now, and how long until the first comes back.
func (s *Balancer) membersAside() (members map[string]bool, back time.Duration) {
	a := &s.aside
	now := time.Now()
	a.access.Lock()
	defer a.access.Unlock()
	for tag, until := range a.until {
		left := until.Sub(now)
		if left <= 0 {
			delete(a.until, tag)
			continue
		}
		if members == nil {
			members = make(map[string]bool)
		}
		members[tag] = true
		if back == 0 || left < back {
			back = left
		}
	}
	return
}

// withoutAside is history with the members set aside as failed ones, while another one answers.
func (s *Balancer) withoutAside(history map[string]*adapter.URLTestHistory) map[string]*adapter.URLTestHistory {
	aside, _ := s.membersAside()
	if len(aside) == 0 {
		return history
	}
	otherAnswers := false
	for tag, his := range history {
		otherAnswers = otherAnswers || !aside[tag] && answers(his)
	}
	if !otherAnswers {
		return history
	}
	used := make(map[string]*adapter.URLTestHistory, len(history))
	for tag, his := range history {
		if aside[tag] && his != nil {
			failed := *his
			failed.Delay = monitoring.TimeoutDelay
			his = &failed
		}
		used[tag] = his
	}
	return used
}

// answered is whether a member has a result that worked, of this run or the last.
func answered(his *adapter.URLTestHistory) bool {
	return his != nil && his.Delay > 0 && his.Delay < monitoring.TimeoutDelay
}
