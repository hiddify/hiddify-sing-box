package monitoring

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
)

// testAgainWait is the pause before the second test: a server that refused, or a network that lost
// a few packets, may answer a moment later.
const testAgainWait = time.Second

// connectionCarrier is a group that closes the connections it opened through a member when the
// member's test fails: a balancer.
type connectionCarrier interface {
	CarriesConnections(tag string) bool
}

// asksAgain reports whether a failed test of an outbound that worked is made a second time before
// it counts: a cycle's test of an outbound that carries a group's connections, which the group
// closes when the test fails. One ping of url_test_timeout decided until then, so a few lost
// packets cut every download and call through a server that was carrying them. One that carries
// nothing has nothing to lose, and a second test of each would double a cycle of timeouts. A test
// that was asked for has its own longer time (stagedURLTest), and a failure check comes after
// failures that were seen already.
func (m *OutboundMonitoring) asksAgain(task *testTask) bool {
	if task.staged || len(task.sites) > 0 {
		return false
	}
	reg := m.reg()
	for tag := range reg.groups {
		state, loaded := reg.outbounds[tag]
		if !loaded {
			continue
		}
		if carrier, isCarrier := state.outbound.(connectionCarrier); isCarrier && carrier.CarriesConnections(task.outboundTag) {
			return true
		}
	}
	return false
}

// missedOnce shows the outbound as unavailable for now, as a staged test's early miss: the groups
// keep its last result, so its connections stay (see confirmed). It then waits testAgainWait; false
// when the monitoring closed meanwhile.
func (m *OutboundMonitoring) missedOnce(task *testTask, missed error, interim func(adapter.URLTestHistory, bool)) bool {
	m.logger.Info("MONITORING ", task.outboundTag, ": missed a test (", missed, ") and carries connections: unavailable for now, testing it again")
	interim(adapter.URLTestHistory{Time: time.Now(), Delay: TimeoutDelay}, true)
	select {
	case <-m.ctx.Done():
		return false
	case <-time.After(testAgainWait):
		return true
	}
}
