package monitoring

import "time"

// keep_top.max_delay: an outbound whose ping is over it counts, for keep top, as one that did not
// answer (timeoutPing): it goes to rest and another takes its place, like a dead one. Its first
// slow ping among the kept ones is tested once more, as a failed one is (keepTopDeadAfter), so a
// single slow sample does not move it.

// keepTopDelay is the ping keep top keeps of a test that took delay milliseconds: timeoutPing for
// one that timed out or is over max_delay, else delay.
func (k *keepTopState) keepTopDelay(delay int32) int32 {
	if pingTimedOut(delay) || k.overMaxDelay(delay) {
		return timeoutPing
	}
	return delay
}

// overMaxDelay reports a ping that answered but slower than keep_top.max_delay.
func (k *keepTopState) overMaxDelay(delay int32) bool {
	if k.options == nil || k.options.MaxDelay <= 0 || !pingAlive(delay) {
		return false
	}
	return time.Duration(delay)*time.Millisecond > time.Duration(k.options.MaxDelay)
}
