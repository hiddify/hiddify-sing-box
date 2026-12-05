package balancer

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
)

// withJitter is the history a strategy ranks by when the group has jitter_weight: each member
// that answered counts as its delay plus weight times its jitter, as the monitoring measured it
// (measure_jitter). Tolerance, stay and the cycle hold then work on that score, so a member with
// a steady path wins over a slightly faster one whose round trips swing, which is what a game or a
// call feels. The score stays below TimeoutDelay: a member that answers is never taken for dead.
// Without a weight, or for a member without a jitter, the history is as measured.
func withJitter(history map[string]*adapter.URLTestHistory, weight float64) map[string]*adapter.URLTestHistory {
	if weight <= 0 {
		return history
	}
	scored := make(map[string]*adapter.URLTestHistory, len(history))
	for tag, his := range history {
		if his == nil || his.Jitter == 0 || his.Delay == 0 || his.Delay >= monitoring.TimeoutDelay {
			scored[tag] = his
			continue
		}
		copied := *his
		score := float64(his.Delay) + weight*float64(his.Jitter)
		if score >= float64(monitoring.TimeoutDelay) {
			score = float64(monitoring.TimeoutDelay - 1)
		}
		copied.Delay = uint16(score)
		scored[tag] = &copied
	}
	return scored
}
