package monitoring

import (
	"time"

	C "github.com/sagernet/sing-box/constant"
)

// While no outbound works, the tests do not wait for the silent ones. Ten tests run at once, each
// for url_test_timeout: with sixty servers at the front of a list that answer nothing, the first one
// that works was tested after 25 s, and the app was connecting all that time. A server that works
// answers within a second or so, so one silent for silentAfter keeps its test, to its own deadline,
// but no longer the place of the next one. silentFactor bounds the tests open at once, for the
// memory of a phone's VPN process; and once an outbound works, there is no hurry.
const (
	silentAfter  = 1500 * time.Millisecond
	silentFactor = 3
)

// executeSearching is executeTask for a worker: it returns when the test is over, or, while no
// outbound works, when it has been silent for silentAfter and fewer than silentFactor times the
// workers' tests are open; the test then goes on beside the worker's next one.
func (m *OutboundMonitoring) executeSearching(task *testTask) {
	done := make(chan struct{})
	m.workerWG.Add(1) // the worker, which calls this, holds the group: not a race with its Wait
	go func() {
		defer m.workerWG.Done()
		defer close(done)
		m.executeTask(task)
	}()
	silent := time.NewTimer(silentAfter)
	defer silent.Stop()
	select {
	case <-done:
		return
	case <-silent.C:
	}
	if m.anyWorks() {
		<-done
		return
	}
	select {
	case <-done:
	case m.silentTests <- struct{}{}:
		go func() {
			<-done
			<-m.silentTests
		}()
	}
}

// anyWorks reports whether the last test of some proxy answered in this run, on this network.
func (m *OutboundMonitoring) anyWorks() bool {
	reg := m.reg()
	for tag, state := range reg.outbounds {
		if _, isGroup := reg.groups[tag]; isGroup || state.outbound.Type() == C.TypeDirect {
			continue
		}
		state.mu.Lock()
		works := state.workedLocked() && !state.invalid
		state.mu.Unlock()
		if works {
			return true
		}
	}
	return false
}

// keepTopWindowLocked is how many outbounds a stage tests now, of batch: more by the silent ones
// while the pick has found none that answers. next is when another one counts as silent; zero when
// none will.
func (m *OutboundMonitoring) keepTopWindowLocked(batch int, now time.Time) (window int, next time.Time) {
	k := &m.keepTop
	if batch <= 0 || !k.picking || k.round > 0 {
		return batch, time.Time{}
	}
	for _, ping := range k.pings {
		if ping.pick == k.pick && pingAlive(ping.Delay) {
			return batch, time.Time{}
		}
	}
	window = batch
	for _, tag := range k.batch {
		if ping := k.pings[tag]; ping != nil && ping.pick == k.pick {
			continue
		}
		if at := k.batchAt[tag].Add(silentAfter); !now.Before(at) {
			window++
		} else if next.IsZero() || at.Before(next) {
			next = at
		}
	}
	if window >= silentFactor*batch {
		return silentFactor * batch, time.Time{}
	}
	return window, next
}

// keepTopBatch is keep_top.batch, or its default.
func (k *keepTopState) keepTopBatch() int {
	if k.options == nil || k.options.Batch == 0 {
		return keepTopBatchDefault
	}
	return k.options.Batch
}
