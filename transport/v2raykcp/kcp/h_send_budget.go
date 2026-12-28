package kcp

import (
	"sync/atomic"

	"github.com/sagernet/sing/common"
)

// Each connection keeps up to max_sending_window (2 MiB) that is sent and not acknowledged yet. mKCP has no congestion
// control, so an upload fills it at once: with twenty of them that was 60 MB, and a few ended the VPN of an iPhone, which
// has 50 MB for everything. So the connections of a client share one budget, those that send in equal parts: without that
// the first three on a long line took all of it. sendWindowLeast segments each keeps in any case, so that none stops.
//
// A server's connections belong to many users, whose downloads must not wait for each other: they share a budget only
// where memory is short.
type sendBudget struct {
	most    int64
	waiting atomic.Int64 // bytes in the sending windows
	senders atomic.Int32 // windows that hold any
}

const sendWindowLeast = 48

var (
	clientBudget = sendBudget{most: 8 << 20}
	smallBudget  = sendBudget{most: 5 << 20}
)

// budgetOf is what a new connection shares, nil for a window of its own.
func budgetOf(config *Config) *sendBudget {
	switch {
	case common.LowMemory:
		return &smallBudget
	case config.Client:
		return &clientBudget
	}
	return nil
}

func (sw *SendingWindow) hTake(segment *DataSegment) {
	if sw.budget == nil {
		return
	}
	if sw.waiting == 0 {
		sw.budget.senders.Add(1)
	}
	size := int64(segment.payload.Cap())
	sw.waiting += size
	sw.budget.waiting.Add(size)
}

func (sw *SendingWindow) hGiveBack(segment *DataSegment) {
	if sw.budget == nil {
		return
	}
	size := int64(segment.payload.Cap())
	sw.waiting -= size
	sw.budget.waiting.Add(-size)
	if sw.waiting == 0 {
		sw.budget.senders.Add(-1)
	}
}

// allows reports whether a window of length segments, which took so many bytes, may add one.
func (b *sendBudget) allows(length uint32, took int64) bool {
	return b == nil || length < sendWindowLeast ||
		b.waiting.Load() < b.most && took < b.most/int64(max(1, b.senders.Load()))
}
