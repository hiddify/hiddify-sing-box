package monitoring

import (
	"context"
	"fmt"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing/common/json/badoption"
)

// defaultOnDemandTimeouts: testing at 2 s, unavailable for now at 4 s, failed at 10 s; see
// stagedURLTest.
var defaultOnDemandTimeouts = []time.Duration{2 * time.Second, 4 * time.Second, 10 * time.Second}

// onDemandTimeouts is the option's list, rising and without zeros, or the default.
func onDemandTimeouts(options badoption.Listable[badoption.Duration]) []time.Duration {
	var marks []time.Duration
	for _, d := range options {
		if v := d.Build(); v > 0 && (len(marks) == 0 || v > marks[len(marks)-1]) {
			marks = append(marks, v)
		}
	}
	if len(marks) == 0 {
		return defaultOnDemandTimeouts
	}
	return marks
}

// stagedURLTest is the URL test of a test asked for: a tap on a proxy, a selection. It is one
// attempt, a single ping, with the last mark as its deadline. The marks before the last only tell
// the app how it goes while there is no answer: the one just before the deadline shows the
// outbound as unavailable for now, and the earlier ones as being tested (both tentative, see
// applyInterim and confirmed). By default that is "testing" at 2 s, unavailable for now at 4 s
// and failed at 10 s. The answer wins at once, however late; a failure ends the test at once,
// failed for good. A failed attempt used to be tried again at each mark, a second and third ping
// that cost more than it found.
//
// An outbound that worked in this run (worked) starts at the second mark: it keeps its result,
// with no "testing" in between, until it shows as unavailable for now.
func (m *OutboundMonitoring) stagedURLTest(parent context.Context, link string, out adapter.Outbound, interim func(adapter.URLTestHistory, bool), worked bool) (uint16, error) {
	marks := m.onDemand
	if worked && len(marks) > 1 {
		marks = marks[1:]
	}
	if factor := m.timeoutFactor(out); factor != 1 {
		marks = scaleMarks(marks, factor)
	}
	deadline := marks[len(marks)-1]
	notices := marks[:len(marks)-1] // the last of them: unavailable for now; the others: testing
	if interim == nil {
		notices = nil
	}
	ctx, cancel := context.WithTimeout(parent, deadline)
	defer cancel()
	type result struct {
		delay uint16
		err   error
	}
	results := make(chan result, 1)
	go func() {
		delay, err := urltest.URLTest(ctx, link, out)
		results <- result{delay, err}
	}()
	start := time.Now()
	m.logger.Info("MONITORING test ", out.Tag(), ": one attempt, notices at ", fmt.Sprint(notices), ", deadline ", deadline, " (worked before: ", worked, ")")
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for {
		var due <-chan time.Time
		if len(notices) > 0 {
			if timer == nil {
				timer = time.NewTimer(time.Until(start.Add(notices[0])))
			}
			due = timer.C
		}
		select {
		case <-ctx.Done():
			return TimeoutDelay, ctx.Err()
		case r := <-results:
			if r.err == nil && r.delay > 0 && r.delay < TimeoutDelay {
				return r.delay, nil
			}
			return TimeoutDelay, r.err
		case <-due:
			timer = nil
			notices = notices[1:]
			if len(notices) > 0 {
				m.logger.Info("MONITORING ", out.Tag(), ": no answer after ", time.Since(start).Round(time.Millisecond), ": testing")
				interim(adapter.URLTestHistory{Time: time.Now()}, true)
			} else {
				m.logger.Info("MONITORING ", out.Tag(), ": no answer after ", time.Since(start).Round(time.Millisecond), ": unavailable for now")
				interim(adapter.URLTestHistory{Time: time.Now(), Delay: TimeoutDelay}, true)
			}
		}
	}
}

// scaleMarks is marks, each factor times as long.
func scaleMarks(marks []time.Duration, factor time.Duration) []time.Duration {
	scaled := make([]time.Duration, len(marks))
	for i, mark := range marks {
		scaled[i] = factor * mark
	}
	return scaled
}
