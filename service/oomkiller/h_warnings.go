package oomkiller

import (
	"sync"
	"time"
)

const (
	warningInterval    = 30 * time.Second
	warningMinInterval = time.Second
	warningGrowth      = 2 * 1024 * 1024
)

// systemWarnings decides which of the system's memory warnings are worth a cleanup.
//
// While the whole device is short of memory, iOS repeats its critical warning more than once a
// second, whatever this process holds. Each cleanup collects all garbage, writes the cache file and
// the report, and makes the windows small for a moment. The next one finds nothing more to free: on
// a phone with 2 GB, five of six collections came from here, and an idle VPN used 17% of a core.
type systemWarnings struct {
	access sync.Mutex
	last   time.Time
	usage  uint64 // after the last cleanup
}

// due says whether to clean up now: at the first warning, when the memory grew since the last
// cleanup, or when that was long ago. Memory near the limit does not wait for a warning, the timer
// looks at that itself.
func (w *systemWarnings) due(now time.Time, usage uint64) bool {
	w.access.Lock()
	defer w.access.Unlock()
	if !w.last.IsZero() {
		since := now.Sub(w.last)
		if since < warningMinInterval || since < warningInterval && usage < w.usage+warningGrowth {
			return false
		}
	}
	w.last, w.usage = now, usage
	return true
}

func (w *systemWarnings) cleaned(usage uint64) {
	w.access.Lock()
	defer w.access.Unlock()
	w.usage = usage
}
