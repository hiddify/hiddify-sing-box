package monitoring

import "time"

// due reports whether a cycle tests an outbound whose last result is of tested. Its next test
// belongs one interval after that, and the cycles are one interval apart, so it is tested in the
// cycle nearest to that time: this one, once half an interval has passed. A result has the time its
// test ended, always a little after its cycle started, so at the next cycle it is never a whole
// interval old: when that was asked for, an outbound that answered was tested in every other cycle
// only, and the transfer check, which follows a cycle that tested something, ran as rarely
// (hiddify-app #3151). One tested on request shortly before the cycle is still left out.
func (m *OutboundMonitoring) due(tested time.Time) bool {
	return time.Since(tested) >= m.interval()/2
}
