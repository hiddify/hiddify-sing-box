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
	hFlowRecheck   = 100 * time.Millisecond // a low-water event may come before the wait for it
)

// hFlowChannel is the data channel a tunnel writes to.
type hFlowChannel interface {
	BufferedAmount() uint64
	SetBufferedAmountLowThreshold(threshold uint64)
	OnBufferedAmountLow(f func())
}

// FlowGate holds back data messages while a data channel has much queued.
type FlowGate struct {
	channel hFlowChannel
	high    uint64 // more than this queued: wait
	lowest  uint64 // until this is left
	access  sync.Mutex
	low     chan struct{}
	done    chan struct{}
	once    sync.Once
}

// limitQueue bounds what the tunnel queues on its data channel.
func (t *DCTunnel) limitQueue(channel hFlowChannel) {
	t.flow = NewFlowGate(channel, t.maxQueued)
}

// NewFlowGate is the gate of channel. maxQueued is what may wait on it, 0 is 1 MiB.
func NewFlowGate(channel hFlowChannel, maxQueued uint64) *FlowGate {
	if maxQueued == 0 {
		maxQueued = hFlowHighWater
	}
	gate := &FlowGate{
		channel: channel, high: maxQueued, lowest: maxQueued / 2,
		low: make(chan struct{}, 1), done: make(chan struct{}),
	}
	channel.SetBufferedAmountLowThreshold(gate.lowest)
	channel.OnBufferedAmountLow(func() {
		select {
		case gate.low <- struct{}{}:
		default:
		}
	})
	return gate
}

// Wait returns when a data message may be queued, at once for any other message and after close.
func (g *FlowGate) Wait(msgType byte) {
	if g == nil || msgType != tunnel.MsgData {
		return
	}
	g.access.Lock()
	defer g.access.Unlock()
	if g.channel.BufferedAmount() <= g.high {
		return
	}
	timer := time.NewTicker(hFlowRecheck)
	defer timer.Stop()
	for g.channel.BufferedAmount() > g.lowest {
		select {
		case <-g.low:
		case <-timer.C:
		case <-g.done:
			return
		}
	}
}

// Full tells whether a UDP message is to be dropped: much is queued, and unlike data it can not wait.
func (g *FlowGate) Full(msgType byte) bool {
	if g == nil || msgType != tunnel.MsgUDP && msgType != tunnel.MsgUDPReply {
		return false
	}
	return g.channel.BufferedAmount() > g.high
}

// Close ends every wait, now and later.
func (g *FlowGate) Close() {
	if g != nil {
		g.once.Do(func() { close(g.done) })
	}
}

// HoldsBack tells that the peer slows down when the tunnel's messages are not taken: SCTP and KCP
// have a window, and send again what did not get in. See tunnel.RelayBridge.
func (t *DCTunnel) HoldsBack() bool            { return true }
func (t *MultiTrackKCPTunnel) HoldsBack() bool { return true }
