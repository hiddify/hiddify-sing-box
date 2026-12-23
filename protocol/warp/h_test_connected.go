package warp

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
)

// connectedPoll is how often testWhenConnected looks at the endpoint's status. A variable for tests.
var connectedPoll = time.Second

// testWhenConnected asks for a test of the endpoint once it first connects, as AmneziaWG, Psiphon,
// OpenVPN, SSH and DNSTT do. A test waits about half a minute for an endpoint that is not ready and
// then fails it; registering a device and searching for an endpoint can take longer on a filtered
// network, and a group then left the connected tunnel alone until the next regular test, minutes later.
//
// It ends without a test when the endpoint closes (a test would create a lazy endpoint again only to
// be tested) or fails for good (see fail).
func (w *WARPEndpoint) testWhenConnected() {
	ticker := time.NewTicker(connectedPoll)
	defer ticker.Stop()
	for !w.failed.Load() {
		select {
		case <-w.done:
			return
		case <-w.ctx.Done():
			return
		default:
		}
		if adapter.IsReady(w) {
			w.testNow()
			return
		}
		select {
		case <-w.done:
		case <-w.ctx.Done():
		case <-ticker.C:
		}
	}
}

func (w *WARPEndpoint) askForTest() {
	if monitor := monitoring.Get(w.ctx); monitor != nil {
		_ = monitor.TestNow(w.Tag())
	}
}
