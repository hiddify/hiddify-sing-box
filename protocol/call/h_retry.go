package call

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/transport/call"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

// connectRetryDelays are the waits between failed connects; the last repeats.
var connectRetryDelays = []time.Duration{5 * time.Second, 10 * time.Second, 30 * time.Second, time.Minute}

// errCallEnded is the reason to connect again after a call that was up.
var errCallEnded = E.New("the call ended")

// connectWithRetry connects until ctx ends, and stores each bridge: after a connect that failed,
// and after a joiner's call that ended by itself. afterFirst runs once, after the first try,
// whatever its result, so dials waiting for the start do not wait for the retries.
//
// The one who cancels ctx closes the stored bridge after cancelling. A bridge that comes in
// after that is closed here: it was stored and left open, its call session running on with
// nobody to close it.
func connectWithRetry(ctx context.Context, logger logger.ContextLogger, connect func() (*call.Bridge, error), store func(*call.Bridge), afterFirst func()) {
	for attempt := 0; ; attempt++ {
		bridge, err := connect()
		if err == nil {
			store(bridge)
			if ctx.Err() != nil {
				bridge.Close()
			}
		}
		if afterFirst != nil {
			afterFirst()
			afterFirst = nil
		}
		if err == nil {
			// a creator does not tell its end (nil: waits for ctx only). TODO(hiddify): dion's
			// creator does not join again when its session ends (call page, known limitation 1).
			select {
			case <-ctx.Done():
				return
			case <-bridge.Done():
			}
			bridge.Close()
			attempt, err = 0, errCallEnded
		}
		if ctx.Err() != nil {
			return
		}
		delay := connectRetryDelays[min(attempt, len(connectRetryDelays)-1)]
		logger.ErrorContext(ctx, err, ", retrying in ", delay)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
	}
}
