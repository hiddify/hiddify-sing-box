package rtc

import (
	"sync"
	"time"

	"github.com/sagernet/sing-box/transport/call/tunnel"
)

// A data channel queues without a limit what it cannot send yet. A long upload over a slow call
// filled the memory with it, which ends the VPN extension of iOS, and everything else waited behind
// it. Data now waits while much is queued; the reader of its connection waits with it, and so the app.

const (
	hFlowHighWater = 1 << 20
	hFlowLowWater  = hFlowHighWater / 2
	hFlowRecheck   = 100 * time.Millisecond // a low-water event may come before the wait for it
)

// hFlowChannel is the data channel a tunnel writes to.
type hFlowChannel interface {
	BufferedAmount() uint64
	SetBufferedAmountLowThreshold(threshold uint64)
	OnBufferedAmountLow(f func())
}

type hFlowGate struct {
	channel hFlowChannel
	access  sync.Mutex
	low     chan struct{}
	done    chan struct{}
	once    sync.Once
}

// limitQueue bounds what the tunnel queues on its data channel.
func (t *DCTunnel) limitQueue(channel hFlowChannel) {
	gate := &hFlowGate{channel: channel, low: make(chan struct{}, 1), done: make(chan struct{})}
	channel.SetBufferedAmountLowThreshold(hFlowLowWater)
	channel.OnBufferedAmountLow(func() {
		select {
		case gate.low <- struct{}{}:
		default:
		}
	})
	t.flow = gate
}

// wait returns when a data message may be queued, at once for any other message and after close.
func (g *hFlowGate) wait(msgType byte) {
	if g == nil || msgType != tunnel.MsgData {
		return
	}
	g.access.Lock()
	defer g.access.Unlock()
	if g.channel.BufferedAmount() <= hFlowHighWater {
		return
	}
	timer := time.NewTicker(hFlowRecheck)
	defer timer.Stop()
	for g.channel.BufferedAmount() > hFlowLowWater {
		select {
		case <-g.low:
		case <-timer.C:
		case <-g.done:
			return
		}
	}
}

func (g *hFlowGate) close() {
	if g != nil {
		g.once.Do(func() { close(g.done) })
	}
}
