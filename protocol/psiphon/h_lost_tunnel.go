package psiphon

import (
	"time"

	"github.com/sagernet/sing-box/hiddify/edgescan"
	E "github.com/sagernet/sing/common/exceptions"
)

// The tunnel core gives up only before its first tunnel. Once one came up and was lost, it tries for
// good to connect again, with the settings it was started with: the protocols and the CDN edges that
// got through then, a single edge after a start with the last way, and no scan of its own next to
// them. When the network had closed that way, a first hop (the Unblocker) stayed dead until the user
// turned it off and on. run waited for the core to stop, to search again, which it never did.
//
// So as the first hop, the core has lostTunnelWait to come back by itself, which is quick when the
// server only dropped the connection. Then it is stopped and a new search starts, with a new scan.
// Behind another proxy nothing is scanned, a new start would change nothing, and the core goes on.

var (
	// lostTunnelWait is how long the tunnel core has to replace a lost tunnel; time without a
	// network does not count.
	lostTunnelWait = 30 * time.Second
	lostTunnelPoll = time.Second
)

// lostRestartMax is the longest wait between the attempts of a search after a lost tunnel: the
// outbound was in use, and did get through on this device.
const lostRestartMax = 30 * time.Second

var errTunnelLost = E.New("the tunnel was lost")

// waitTunnelEnd returns once the controller stopped or, as the first hop, once it has had no tunnel
// for lostTunnelWait. It polls only while there is none.
func (h *Outbound) waitTunnelEnd() error {
	if h.scanner == nil {
		h.psiphon.Wait()
		return errControllerStopped
	}
	stopped := make(chan struct{})
	go func() {
		h.psiphon.Wait() // returns with the context too
		close(stopped)
	}()
	for {
		if h.psiphon.IsConnected() {
			select {
			case <-stopped:
				return errControllerStopped
			case <-h.psiphon.lost:
			}
		}
		var without time.Duration
		for !h.psiphon.IsConnected() {
			select {
			case <-stopped:
				return errControllerStopped
			case <-time.After(lostTunnelPoll):
			}
			if !edgescan.Reachable(h.ctx) {
				continue
			}
			if without += lostTunnelPoll; without < lostTunnelWait {
				continue
			}
			if h.psiphon.hasTunnel() { // a notice was missed (see noticeHub)
				h.psiphon.setConnected(true)
				break
			}
			return errTunnelLost
		}
	}
}

var errControllerStopped = E.New("the controller stopped")
