package dialer

import (
	"context"
	"sync"
	"time"
)

// DetourDials follows the dials through a detour. Until one ends, the outbound is still connecting to
// its own server, and a silent destination says nothing about the destination.
type DetourDials struct {
	parent *DetourDials // counts the same dials

	access  sync.Mutex
	running int
	ended   chan struct{}
	endedAt time.Time
}

type detourDialsKey struct{}

// ContextWithDetourDials returns a context whose detour dials count in the returned DetourDials and
// in parent, which several contexts can share.
func ContextWithDetourDials(ctx context.Context, parent *DetourDials) (context.Context, *DetourDials) {
	dials := &DetourDials{parent: parent}
	return context.WithValue(ctx, detourDialsKey{}, dials), dials
}

// State returns a channel that closes once no dial is left, or nil when none runs; then endedAt is
// when the last one ended, zero when there was none.
func (d *DetourDials) State() (running <-chan struct{}, endedAt time.Time) {
	d.access.Lock()
	defer d.access.Unlock()
	return d.ended, d.endedAt
}

func (d *DetourDials) begin() {
	for ; d != nil; d = d.parent {
		d.access.Lock()
		if d.running == 0 {
			d.ended = make(chan struct{})
		}
		d.running++
		d.access.Unlock()
	}
}

func (d *DetourDials) end() {
	for ; d != nil; d = d.parent {
		d.access.Lock()
		d.running--
		if d.running == 0 {
			d.endedAt = time.Now()
			close(d.ended)
			d.ended = nil
		}
		d.access.Unlock()
	}
}

// beginDetourDial counts a dial of ctx, if anyone watches, until the returned function is called.
func beginDetourDial(ctx context.Context) func() {
	dials, _ := ctx.Value(detourDialsKey{}).(*DetourDials)
	dials.begin()
	return dials.end
}
