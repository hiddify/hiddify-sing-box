package monitoring

import (
	"context"
	"fmt"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing/common/json/badoption"
)

// defaultOnDemandTimeouts: unavailable for now after 2 s (4 s for an outbound that worked in
// this run), final at 10 s.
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
// the app: with no answer by the first of them, the outbound shows as unavailable for now
// (tentative, see confirmed). The answer wins at once, however late; a failure ends the test at
// once, failed for good. A failed attempt used to be tried again at each mark, a second and third
// ping that cost more than it found.
//
// The first mark is for an outbound nothing is known of: no result of this run, or only the one
// cached from the previous run, so that the app shows something of it within seconds. An
// outbound that worked in this run (worked) keeps its result past the first mark instead of
// showing as unavailable after one slow answer: its marks start at the second.
func (m *OutboundMonitoring) stagedURLTest(parent context.Context, link string, out adapter.Outbound, interim func(adapter.URLTestHistory, bool), worked bool) (uint16, error) {
	marks := m.onDemand
	if worked && len(marks) > 1 {
		marks = marks[1:]
	}
	if factor := m.timeoutFactor(out); factor != 1 {
		marks = scaleMarks(marks, factor)
	}
	ctx, cancel := context.WithTimeout(parent, marks[len(marks)-1])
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
	m.logger.Info("MONITORING test ", out.Tag(), ": one attempt, unavailable for now at ", fmt.Sprint(marks[:len(marks)-1]), ", deadline ", marks[len(marks)-1], " (worked before: ", worked, ")")
	var due <-chan time.Time
	if interim != nil && len(marks) > 1 {
		timer := time.NewTimer(marks[0])
		defer timer.Stop()
		due = timer.C
	}
	for {
		select {
		case <-ctx.Done():
			return TimeoutDelay, ctx.Err()
		case r := <-results:
			if r.err == nil && r.delay > 0 && r.delay < TimeoutDelay {
				return r.delay, nil
			}
			return TimeoutDelay, r.err
		case <-due:
			due = nil
			m.logger.Info("MONITORING ", out.Tag(), ": no answer after ", time.Since(start).Round(time.Millisecond), ": unavailable for now")
			interim(adapter.URLTestHistory{Time: time.Now(), Delay: TimeoutDelay}, true)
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
