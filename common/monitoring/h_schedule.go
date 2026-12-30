package monitoring

import (
	"time"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service/pause"
)

// The schedule of the monitoring: how often the outbounds are tested, after how long without use
// the tests stop, and whether their jitter is measured. A hot reload changes it in place
// (SetSchedule), so an app that switches its auto select goal, which sets the three, does not
// restart the core and drop its connections (hiddify-app #2522).

// interval is how often the outbounds are tested.
func (m *OutboundMonitoring) interval() time.Duration {
	return time.Duration(m.mainInterval.Load())
}

// idle is how long the tests go on without the outbounds being used.
func (m *OutboundMonitoring) idle() time.Duration {
	return time.Duration(m.idleTimeout.Load())
}

// scheduleOf is the interval and idle timeout of options, with the defaults for what is unset.
func scheduleOf(options option.MonitoringOptions) (interval, idle time.Duration) {
	interval, idle = options.Interval.Build(), options.IdleTimeout.Build()
	if interval <= 0 {
		interval = defaultInterval
	}
	if idle <= 0 {
		idle = defaultIdleTimeout
	}
	return interval, idle
}

// storeSchedule sets the schedule of options and what is measured beyond the URL test (see
// quality), and reports whether the interval changed and whether jitter measuring was turned on.
// The transfer check needs no retest: it runs after the next cycle. Nor does the failure check (see
// h_failure_check.go): it counts from the next failed connection.
func (m *OutboundMonitoring) storeSchedule(options option.MonitoringOptions) (intervalChanged, jitterOn bool) {
	interval, idle := scheduleOf(options)
	intervalChanged = time.Duration(m.mainInterval.Swap(int64(interval))) != interval
	m.idleTimeout.Store(int64(idle))
	measured := qualityOf(options)
	previous := m.quality.Swap(measured)
	jitterOn = measured.jitter && (previous == nil || !previous.jitter)
	if m.failureCheck.Swap(failureCheckOf(options)) != nil && options.FailureCheck == nil {
		m.dialFailures.Clear() // off: nothing reads them again
	}
	return intervalChanged, jitterOn
}

// SetSchedule applies the schedule of options to the running monitoring. A new interval resets
// the running ticker: the next cycle comes one new interval from now. Turning jitter measuring on
// tests every outbound again at once, as a group that ranks by jitter has none to rank by until
// then; turning it off keeps the results, which only those groups read. Turning the transfer
// check off forgets its results: every balancer ranks by them, and nothing checks them again.
func (m *OutboundMonitoring) SetSchedule(options option.MonitoringOptions) {
	m.access.Lock()
	transferChecked := m.measures().transfer != nil
	intervalChanged, jitterOn := m.storeSchedule(options)
	if intervalChanged && m.mainTicker != nil {
		interval := m.interval()
		m.mainTicker.Reset(interval)
		// the callback resets the ticker to its interval after a pause: the new one
		m.pause.UnregisterCallback(m.pauseCallback)
		m.pauseCallback = pause.RegisterTicker(m.pause, m.mainTicker, interval, nil)
	}
	running := m.started && !m.closed
	m.access.Unlock()
	m.logger.Info("MONITORING schedule: every ", m.interval(), ", idle after ", m.idle(), ", jitter ", options.MeasureJitter, ", transfer check ", m.measures().transfer != nil, ", failure check ", m.failureCheck.Load() != nil)
	m.keepTopEvaluate() // a longer idle timeout may let it go on
	if transferChecked && m.measures().transfer == nil {
		m.stopTransfers()
		m.forgetTransfers(nil)
	}
	if jitterOn && running {
		m.retestEvery("jitter is measured from now")
	}
}

// retestEvery tests every outbound again, in a cycle whose results the groups take at once.
func (m *OutboundMonitoring) retestEvery(reason string) {
	select {
	case <-m.ctx.Done():
		return
	default:
	}
	m.logger.Info("MONITORING ", reason, ": testing every outbound again")
	for _, state := range m.reg().outbounds {
		state.mu.Lock()
		state.invalid = true
		state.mu.Unlock()
	}
	m.Touch()
	m.periodicCycle.Store(false)
	if !m.startCycleOnce() {
		// a cycle is running: it may have tested some before jitter was on, so it runs once more
		m.runAgain()
	}
}
