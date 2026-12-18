package balancer

import (
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
)

// scored is the history a strategy ranks by: the delay of each member as measured, made worse
// by what the monitoring measured beyond the URL test. Tolerance, stay and the cycle hold then
// work on that score. The score of a member that answers stays below TimeoutDelay: it is never
// taken for dead. The monitoring's history is not changed.
//
//   - jitter: with jitter_weight, a member counts as its delay plus weight times its jitter
//     (measure_jitter), so a member with a steady path wins over a slightly faster one whose round
//     trips swing, which is what a game or a call feels.
//   - transfer time: with transfer_weight, a member that passed the transfer check counts as its
//     score plus weight times the time its transfers took, so the member that moves the check's
//     sizes fastest wins over one with a lower delay that moves them slowly. A member with no
//     time (not a candidate of the check, or not checked yet) counts as the slowest measured
//     one: it is not known to be faster. Without a measured time the weight counts for nothing.
//   - transfer: once a member of the group passed the transfer check (transfer_check), a member
//     that failed it ranks behind every member that did not fail, in its own order. Before one
//     passed the endpoint may be what failed, and the check counts for nothing.
func scored(history map[string]*adapter.URLTestHistory, jitterWeight, transferWeight float64) map[string]*adapter.URLTestHistory {
	transferPassed := transferCounts(history)
	var slowestTransfer uint32 // the longest transfer time measured in the group
	if transferWeight > 0 {
		for _, his := range history {
			if scorable(his) && !failedTransfer(his) && his.TransferTime > slowestTransfer {
				slowestTransfer = his.TransferTime
			}
		}
	}
	if jitterWeight <= 0 && !transferPassed && slowestTransfer == 0 {
		return history
	}
	scores := make(map[string]float64, len(history))
	var worstCarrying float64 // the worst score of the members that did not fail the transfer check
	for tag, his := range history {
		if !scorable(his) {
			continue
		}
		score := float64(his.Delay)
		if jitterWeight > 0 {
			score += jitterWeight * float64(his.Jitter)
		}
		if slowestTransfer > 0 && !failedTransfer(his) {
			took := his.TransferTime
			if took == 0 {
				took = slowestTransfer
			}
			score += transferWeight * float64(took)
		}
		scores[tag] = score
		if !failedTransfer(his) && score > worstCarrying {
			worstCarrying = score
		}
	}
	result := make(map[string]*adapter.URLTestHistory, len(history))
	for tag, his := range history {
		score, ok := scores[tag]
		if !ok {
			result[tag] = his
			continue
		}
		if transferPassed && failedTransfer(his) {
			score += worstCarrying
		}
		if score >= float64(monitoring.TimeoutDelay) {
			score = float64(monitoring.TimeoutDelay - 1)
		}
		if uint16(score) == his.Delay {
			result[tag] = his
			continue
		}
		copied := *his
		copied.Delay = uint16(score)
		result[tag] = &copied
	}
	return result
}

// scorable reports a member whose last test answered, in this run or a cached one.
func scorable(his *adapter.URLTestHistory) bool {
	return his != nil && his.Delay != 0 && his.Delay < monitoring.TimeoutDelay
}

// failedTransfer reports a member that failed the transfer check.
func failedTransfer(his *adapter.URLTestHistory) bool {
	return his != nil && his.Transfer != nil && !*his.Transfer
}

// transferCounts reports whether the transfer check counts for the group: a member that answers
// passed it, so the endpoint works (see scored).
func transferCounts(history map[string]*adapter.URLTestHistory) bool {
	for _, his := range history {
		if answers(his) && his.Transfer != nil && *his.Transfer {
			return true
		}
	}
	return false
}

// leavesFailedTransfer reports a selection that lowest-delay leaves whatever its tolerance and
// stay: current, the member in use, failed the transfer check, the check counts for the group,
// and best did not fail it. The score alone left such a member only for one faster by the
// tolerance: at 40 ms beside a single other member at 200 ms it scored 240 and stayed, with
// tolerance_ratio 1 (a member is kept while it answers) it always stayed, and within the stay it
// stayed until the next cycle, all the while carrying the traffic it stalls.
func leavesFailedTransfer(history map[string]*adapter.URLTestHistory, current, best *adapter.URLTestHistory) bool {
	return failedTransfer(current) && best != nil && !failedTransfer(best) && transferCounts(history)
}
