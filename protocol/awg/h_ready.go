package awg

import (
	"context"
	"time"

	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
)

// The endpoint is ready, and tested, as soon as its first handshake is through (hiddify-app#3039).
//
// It asked the device whether it was "under load", which says that a server's queue of handshakes is
// long and is never true of a client: every AmneziaWG endpoint was "connecting" for the whole 10
// seconds of readyWait, whatever the server's answer took, and the monitoring does not test an
// outbound that is connecting, nor does the DNS group ask through it.
//
// A tunnel without a handshake after readyWait is taken for ready all the same, so that its test
// fails and says so. Its handshake may still come: the first one was lost and the next goes out a few
// seconds later, the peer's domain was resolved late, or its first address does not answer and the
// next one is tried after a while. It is tested again then, not at the next regular test,
// minutes later.

// Variables for tests.
var (
	readyWait = 10 * time.Second
	// lateWait is how long after readyWait a first handshake is still waited for: WireGuard gives up on
	// a handshake after 90 seconds.
	lateWait = 2 * time.Minute
)

// hasPeerAddress reports whether the endpoint can start a handshake itself: a server, which waits
// for its peers, cannot.
func hasPeerAddress(peers []option.AwgPeerOptions) bool {
	return common.Any(peers, func(it option.AwgPeerOptions) bool {
		return it.Address != "" && it.Port != 0
	})
}

// startReadiness follows the endpoint's first handshake until ctx, the endpoint's own, ends: a
// closed one asks for no test, which would create a lazy endpoint again only to be tested.
func (w *Endpoint) startReadiness(ctx context.Context) {
	if !w.connects {
		w.ready.Store(true) // nothing to wait for
		return
	}
	if w.peers == nil { // else once it is resolved, see SetPeerEndpoint in transport/awg
		w.Device.StartHandshake()
	}
	go w.followReadiness(ctx, w.Device.WaitHandshake, func() {
		if m := monitoring.Get(w.ctx); m != nil {
			m.TestNow(w.Tag())
		}
	})
}

func (w *Endpoint) followReadiness(ctx context.Context, waitHandshake func(context.Context, time.Duration) bool, test func()) {
	for _, wait := range []time.Duration{readyWait, lateWait} {
		connected := waitHandshake(ctx, wait)
		if ctx.Err() != nil {
			return
		}
		if connected || !w.ready.Load() {
			w.ready.Store(true)
			test()
		}
		if connected {
			return
		}
	}
}
