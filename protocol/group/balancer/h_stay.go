package balancer

import "time"

// When the stay of a member that took the selection (minStay) is over, the best known is to take it. But
// a strategy decides only when it is given results, and by then the last ones have come: a cycle is
// over within seconds, and the next one is an interval away, 10 minutes by default. So the group kept, until
// then, whatever it had when the results came in. After a network change that may be any member: the first one
// to answer, or the last one tested when the network was back meanwhile. In 3 of 5 simulated runs one of 150 to 405 ms
// stayed in use beside one of 60 ms (hiddify-app #3178).
//
// So the balancer gives the strategy the results once more when the stay is over, if a faster member was
// turned down for it.

// stayer is a strategy whose choice stays for a while.
type stayer interface {
	// stayLeft is how long the stay goes on for which a faster member was turned down, and whether one was.
	// Once the stay is over it says so one time only: a running cycle may hold the selection (h_cycle_hold.go),
	// and the strategy is not asked then.
	stayLeft() (left time.Duration, turnedDown bool)
}

func (s *LowestDelay) stayLeft() (left time.Duration, turnedDown bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.turnedDown {
		return 0, false
	}
	left = max(s.stay-time.Since(s.switchedAt), 0)
	s.turnedDown = left > 0
	return left, true
}

// stayOver tells when to look again; nil, which never does, when there is no reason to.
func (s *Balancer) stayOver() <-chan time.Time {
	if strategy, stays := s.strategyFn.(stayer); stays {
		if left, turnedDown := strategy.stayLeft(); turnedDown {
			return time.After(left) // at once when it ended since the strategy decided
		}
	}
	return nil
}
