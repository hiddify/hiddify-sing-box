package monitoring

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The timer of the next look, up to an hour away, kept a closed box in memory.
func TestH_KeepTopTimerEndsWithTheMonitoring(t *testing.T) {
	m := new(OutboundMonitoring)
	m.keepTop.timer = time.AfterFunc(time.Hour, m.keepTopEvaluate)
	m.keepTopClose()
	require.False(t, m.keepTop.timer.Stop(), "it is stopped")
	m.keepTop.timer = nil
	m.keepTop.access.Lock()
	m.keepTopArmLocked() // of a test that ended meanwhile
	m.keepTop.access.Unlock()
	require.Nil(t, m.keepTop.timer)
}
