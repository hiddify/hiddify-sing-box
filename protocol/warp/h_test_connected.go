package warp

import (
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
)

// How often testWhenConnected looks at the endpoint: while it connects, and once it is connected.
// Variables for tests.
var (
	connectedPoll = time.Second
	readyPoll     = 5 * time.Second
)

// testWhenConnected asks for a test of the endpoint once it first connects, as AmneziaWG, Psiphon,
// OpenVPN, SSH and DNSTT do. A test waits about half a minute for an endpoint that is not ready and
// then fails it; registering a device and searching for an endpoint can take longer on a filtered
// network, and a group then left the connected tunnel alone until the next regular test, minutes later.
//
// The same holds each time it connects again, after it was lost or with another tunnel in place of one
// that stopped answering: what was tested meanwhile, the endpoint and all that goes through it, failed
// for the endpoint's sake. It followed only the first connect, so behind the Unblocker every server
// stayed failed until the next regular test, or until the user turned it off and on
// (hiddify-app#3089). Only what failed since is tested again (monitoring's Reconnected): a tunnel that
// comes and goes does not have a whole profile tested each time.
//
// It ends when the endpoint closes (a test would create a lazy endpoint again only to be tested) or
// fails for good (see fail).
func (w *WARPEndpoint) testWhenConnected() {
	connecting, connected := connectedPoll, readyPoll
	var (
		tunnel      adapter.Outbound // the one last seen ready, nil before the first
		wasReady    bool             // at the last look
		connectedAt time.Time
		readyAt     time.Time // when it was last seen ready
	)
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-w.done:
			return
		case <-w.ctx.Done():
			return
		case <-timer.C:
		}
		if w.failed.Load() {
			return
		}
		inner := w.currentEndpoint()
		ready := adapter.IsReady(w)
		now := time.Now()
		if ready {
			switch {
			case tunnel == nil:
				connectedAt = now
				w.testNow()
			case !wasReady || inner != tunnel: // a quick replacement is never seen as not ready
				since := lostSince(connectedAt, readyAt)
				connectedAt = now
				w.testAgain(since)
			}
			tunnel, readyAt = inner, now
		}
		wasReady = ready
		if ready {
			timer.Reset(connected)
		} else {
			timer.Reset(connecting)
		}
	}
}

// lostSince is from when on a test may have failed for the sake of a tunnel that connected at
// connectedAt and was last seen ready at readyAt. A dead tunnel shows as ready until its handshake is
// stale, so it may have been dead for that long; not one that held for less, which would have what
// failed after each of its connects tested at the next.
func lostSince(connectedAt, readyAt time.Time) time.Time {
	if since := readyAt.Add(-staleHandshake); since.After(connectedAt) {
		return since
	}
	return readyAt
}

func (w *WARPEndpoint) askForTest() {
	if monitor := monitoring.Get(w.ctx); monitor != nil {
		_ = monitor.TestNow(w.Tag())
	}
}

func (w *WARPEndpoint) askForTestAgain(since time.Time) {
	if monitor := monitoring.Get(w.ctx); monitor != nil {
		monitor.Reconnected(w.Tag(), since)
	}
}
