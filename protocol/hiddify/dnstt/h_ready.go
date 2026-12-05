package dnstt

import (
	"context"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

// readyTimeout is how long a connection made while the resolvers are still being tested waits
// for the first one to pass, as masterdns' ready_timeout does.
const readyTimeout = 30 * time.Second

// retestDelay is the wait before the resolvers are tested again when none passed.
var retestDelay = time.Minute

const (
	stateTesting = 0
	stateReady   = 1
	stateFailed  = -1 // every resolver failed its last test; they are tested again
)

// readyState is the outbound's state, read by connections and the status from other goroutines.
// changed is closed and replaced on every change, so a waiting connection wakes up.
type readyState struct {
	mu      sync.Mutex
	state   int
	changed chan struct{}
}

func (r *readyState) get() (int, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.changed == nil {
		r.changed = make(chan struct{})
	}
	return r.state, r.changed
}

// set changes the state and says whether it changed.
func (r *readyState) set(state int) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.state == state {
		return false
	}
	r.state = state
	if r.changed != nil {
		close(r.changed)
	}
	r.changed = make(chan struct{})
	return true
}

// waitReady waits for a resolver to pass its test, up to readyTimeout, so a connection made right
// after start does not fail while the resolvers are still being tested.
func (h *Outbound) waitReady(ctx context.Context) error {
	timer := time.NewTimer(readyTimeout)
	defer timer.Stop()
	for {
		state, changed := h.ready.get()
		switch state {
		case stateReady:
			return nil
		case stateFailed:
			return h.StatusError()
		}
		select {
		case <-changed:
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return E.New("tunnel not ready after ", readyTimeout, ": none of the ", len(h.candidateResolvers), " resolvers passed the test yet")
		}
	}
}

// testResolvers tests the resolvers until one passes, again every retestDelay while none does,
// until the outbound is closed.
func (h *Outbound) testResolvers() {
	for {
		_ = h.startTestResolver()
		if h.isReady() || h.ctx.Err() != nil {
			return
		}
		h.ready.set(stateFailed)
		h.logger.WarnContext(h.ctx, "none of the ", len(h.candidateResolvers), " resolvers passed the test, testing again in ", retestDelay)
		select {
		case <-h.ctx.Done():
			return
		case <-time.After(retestDelay):
		}
	}
}

// FixedTarget: the DNSTT server forwards every stream to the one service it is set up for; the
// destination of a dial is not sent.
func (h *Outbound) FixedTarget() bool {
	return true
}
