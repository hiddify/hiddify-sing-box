package monitoring

import (
	"context"

	E "github.com/sagernet/sing/common/exceptions"
)

// FailsSites tries sites through the outbound tag again, in the background of its connections, and
// says why it is not to be used for new ones: none of them answers through it, and one does through
// the outbound that carried it before, which sites names. nil when one answers through tag, and when
// none answers there either: the sites are down, take no TLS on port 443, or the network is what
// fails, and nothing is said of the outbound. Its result is not changed, but when no site answered
// through it, it is pinged as well, in its turn.
//
// It blocks until the answers, and before that until retest_gap has passed since the last test of the
// outbound (afterGap); nil when the test is not needed any more.
func (m *OutboundMonitoring) FailsSites(tag string, sites map[string]string) error {
	state := m.getState(tag)
	if state == nil || len(sites) == 0 {
		return nil
	}
	turn := make(chan bool, 1)
	if !m.afterGap(state, true, func(due bool) { turn <- due }) {
		return nil
	}
	select {
	case <-m.ctx.Done():
		return nil
	case due := <-turn:
		if !due {
			return nil
		}
	}
	through := make(map[string]string, len(sites))
	for site := range sites {
		through[site] = tag
	}
	answered, _ := m.anySiteAnswers(through)
	state.testEnded()
	if answered != "" {
		return nil
	}
	_ = m.InvalidateTest(tag)
	site, carrier := m.anySiteAnswers(sites)
	if site == "" {
		return nil
	}
	return E.New("none of ", len(sites), " sites that failed through it answers, ", site, " does through ", carrier)
}

// anySiteAnswers opens each site through the outbound it is mapped to, all at once, and returns the
// first that answers; empty if none does.
func (m *OutboundMonitoring) anySiteAnswers(sites map[string]string) (site string, through string) {
	ctx, cancel := context.WithCancel(m.ctx)
	defer cancel() // the first answer ends the others
	answers := make(chan string, len(sites))
	for host, tag := range sites {
		go func() {
			state := m.getState(tag)
			if state == nil {
				answers <- ""
				return
			}
			siteCtx, end := context.WithTimeout(ctx, m.timeoutFactor(state.outbound)*m.urlTestTimeout)
			defer end()
			if siteAnswers(siteCtx, state.outbound, host) != nil {
				answers <- ""
				return
			}
			answers <- host
		}()
	}
	for range sites {
		if host := <-answers; host != "" {
			return host, sites[host]
		}
	}
	return "", ""
}
