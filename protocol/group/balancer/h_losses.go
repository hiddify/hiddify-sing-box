package balancer

import (
	"slices"
	"time"
)

// A server may lose a part of its connections and carry the others: a filter drops some of the new
// connections to it, or it has too many users. No test finds that. A ping is one connection, and
// answers most of the time; the connections it fails are seldom failover_invalid_after in a row; and
// of the sites that failed, one answers when they are tried again. But each connection it loses waits
// failover_delay for another member, so with three of ten lost the apps hung for as long as the
// server stayed in use, minutes, while its ping looked good (hiddify-app #3128).
//
// So the last connections sent to each member are kept: those it carried, and those that another
// member carried in its place, with how long they had waited. A member is invalid for failover_rest, as
// one whose sites failed (h_set_aside.go), when
//   - it lost failover_invalid_after of its last connections, a quarter of them or more;
//   - in several separate stretches, with connections it carried in between. However many are lost in
//     one stretch, that is one outage, which is over or is not: the tests tell;
//   - and what they waited, shared among all its connections, is more than what another member's
//     ping adds.
//
// It carries some, so one more that is answered through it changes nothing.
//
// A connection that no member carried counts for nothing: the site may be down. And when several
// members lose connections one after the other, or none is left that does not, it is the network that
// loses them: all are valid again, and none is judged by it for failover_rest, or until the network
// changes.

const (
	// lossWindow × failover_invalid_after is how many of its last connections a member is judged by.
	lossWindow = 4
	// lossStretches is in how many separate stretches connections have to be lost.
	lossStretches = 3
)

// sentConn is a connection that was sent to a member, and answered through it or another one.
type sentConn struct {
	at     time.Time     // when the member was asked to open it
	lost   bool          // another member carried it
	waited time.Duration // lost: how long it had waited for this one
}

// sentTo is a sentConn and its member.
type sentTo struct {
	member string
	sentConn
}

// losses is what became of the connections of a member, conns in the order they were sent: how many were
// lost, in how many separate stretches, and how long they waited, shared among all of them.
func losses(conns []sentConn) (lost int, stretches int, wait time.Duration) {
	var stretchAt time.Time
	inStretch := false
	for _, conn := range conns {
		if !conn.lost {
			inStretch = false
			continue
		}
		lost++
		wait += conn.waited
		// the connections of one page are sent together, and what is lost of them is one moment's
		if !inStretch && (stretches == 0 || conn.at.Sub(stretchAt) >= outdoneGap) {
			stretches++
			stretchAt = conn.at
		}
		inStretch = true
	}
	if len(conns) > 0 {
		wait /= time.Duration(len(conns))
	}
	return
}

// noteSent notes a connection sent to member, now that it was answered, and sets the member aside when it
// loses connections.
func (s *Balancer) noteSent(member string, conn sentConn) {
	limit := s.options.FailoverInvalidAfter
	if limit <= 0 {
		return
	}
	now, rest := time.Now(), s.failoverRest()
	a := &s.aside
	a.access.Lock()
	if now.Before(a.networkLoses) || now.Before(a.until[member]) {
		a.access.Unlock()
		return
	}
	conns := slices.DeleteFunc(a.sent[member], func(old sentConn) bool { return now.Sub(old.at) > rest })
	// one that was lost is answered later than those sent after it
	place, _ := slices.BinarySearchFunc(conns, conn, func(old, conn sentConn) int { return old.at.Compare(conn.at) })
	conns = slices.Insert(conns, place, conn)
	if over := len(conns) - lossWindow*limit; over > 0 {
		conns = slices.Delete(conns, 0, over)
	}
	if a.sent == nil {
		a.sent = make(map[string][]sentConn)
	}
	a.sent[member] = conns
	lost, stretches, wait := losses(conns)
	if !conn.lost || lost < limit || stretches < lossStretches {
		a.access.Unlock()
		return
	}
	better, others := s.otherMembers(member, wait)
	losing := 1 + a.losingLocked(now)
	network := losing >= s.failoverMembers() || !others && losing > 1
	if !better && !network { // it still opens connections sooner than the others
		a.access.Unlock()
		return
	}
	if network {
		for tag := range a.losing {
			delete(a.until, tag)
		}
		a.losing, a.sent = nil, nil
		a.networkLoses = now.Add(rest)
	} else {
		delete(a.sent, member)
		if a.until == nil {
			a.until = make(map[string]time.Time)
		}
		if a.losing == nil {
			a.losing = make(map[string]bool)
		}
		a.until[member], a.losing[member] = now.Add(rest), true
	}
	a.access.Unlock()
	if network {
		s.logger.Warn("member ", member, " lost ", lost, " of its last ", len(conns), " connections, as others do: it is the network, all are valid")
	} else {
		s.logger.Warn("member ", member, " lost ", lost, " of its last ", len(conns), " connections, they waited ", wait.Round(time.Millisecond), " on average: invalid for ", rest)
	}
	a.notify()
}

// losingLocked is how many members are set aside now because they lose connections; access is held.
func (a *setAside) losingLocked(now time.Time) (count int) {
	for tag := range a.losing {
		if now.Before(a.until[tag]) {
			count++
		}
	}
	return
}

// otherMembers tells of the members beside member that answer their tests and are not set aside:
// whether there are any, and whether one of them is better than member, whose connections wait this
// long on average: faster by the tolerance, once that wait is added to the ping of member.
func (s *Balancer) otherMembers(member string, wait time.Duration) (better bool, any bool) {
	results := s.results.Load()
	if results == nil {
		return false, false
	}
	own := results.used[member]
	tolerance, ratio := s.tolerance, s.options.ToleranceRatio
	if tolerance == 0 {
		tolerance = defaultTolerance
	}
	if ratio <= 0 {
		ratio = defaultToleranceRatio
	}
	for tag, his := range results.used {
		if tag == member || !answers(his) {
			continue
		}
		any = true
		better = better || answers(own) && int64(his.Delay)+int64(switchThreshold(his.Delay, tolerance, ratio)) < int64(own.Delay)+wait.Milliseconds()
	}
	return
}
