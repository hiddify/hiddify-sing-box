package rtc

import (
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/transport/call/tunnel"

	"github.com/stretchr/testify/require"
)

// hSlowChannel queues all that is written to it, as a data channel does, until drain.
type hSlowChannel struct {
	discardRawConn
	access sync.Mutex
	queued uint64
	most   uint64
	low    func()
}

func (c *hSlowChannel) Write(p []byte) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	c.queued += uint64(len(p))
	c.most = max(c.most, c.queued)
	return len(p), nil
}

func (c *hSlowChannel) BufferedAmount() uint64 {
	c.access.Lock()
	defer c.access.Unlock()
	return c.queued
}

func (c *hSlowChannel) SetBufferedAmountLowThreshold(uint64) {}
func (c *hSlowChannel) OnBufferedAmountLow(f func())         { c.low = f }

func (c *hSlowChannel) drain() {
	c.access.Lock()
	c.queued = 0
	c.access.Unlock()
	c.low()
}

func TestH_DataChannelQueueIsBounded(t *testing.T) {
	channel := new(hSlowChannel)
	dcTunnel := &DCTunnel{raw: channel, logger: benchLogger{}, readBuf: 4096}
	dcTunnel.limitQueue(channel)
	const chunk = 16 * 1024
	frame := tunnel.EncodeFrame(1, tunnel.MsgData, make([]byte, chunk))
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for range 256 { // 4 MiB
			dcTunnel.SendData(frame)
		}
	}()
	select {
	case <-sent:
		t.Fatal("4 MiB were queued on a channel that sends nothing")
	case <-time.After(200 * time.Millisecond):
	}

	// control messages do not wait
	control := make(chan struct{})
	go func() {
		dcTunnel.SendData(tunnel.EncodeFrame(2, tunnel.MsgConnect, []byte("example.com:443")))
		close(control)
	}()
	select {
	case <-control:
	case <-time.After(time.Second):
		t.Fatal("a control message waits behind the data")
	}

	require.Eventually(t, func() bool {
		channel.drain()
		select {
		case <-sent:
			return true
		default:
			return false
		}
	}, 10*time.Second, time.Millisecond)
	require.LessOrEqual(t, channel.most, uint64(hFlowHighWater+2*chunk))
}

// The end of the channel ends the wait.
func TestH_DataChannelQueueEndsWithTheChannel(t *testing.T) {
	channel := &hSlowChannel{queued: 2 * hFlowHighWater}
	dcTunnel := &DCTunnel{raw: channel, logger: benchLogger{}, readBuf: 4096}
	dcTunnel.limitQueue(channel)
	sent := make(chan struct{})
	go func() {
		dcTunnel.SendData(tunnel.EncodeFrame(1, tunnel.MsgData, []byte("data")))
		close(sent)
	}()
	dcTunnel.readLoop() // ends at once: the channel answers EOF
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("a send waits on a closed channel")
	}
}

// max_buffered_amount sets how much may be queued.
func TestH_DataChannelQueueLimitIsSet(t *testing.T) {
	const chunk, limit = 1024, 8 * 1024
	channel := new(hSlowChannel)
	dcTunnel := &DCTunnel{raw: channel, logger: benchLogger{}, readBuf: 4096, maxQueued: limit}
	dcTunnel.limitQueue(channel)
	frame := tunnel.EncodeFrame(1, tunnel.MsgData, make([]byte, chunk))
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for range 64 {
			dcTunnel.SendData(frame)
		}
	}()
	require.Eventually(t, func() bool {
		time.Sleep(5 * time.Millisecond)
		channel.drain()
		select {
		case <-sent:
			return true
		default:
			return false
		}
	}, 10*time.Second, time.Millisecond)
	require.LessOrEqual(t, channel.most, uint64(limit+2*chunk))
}

// UDP does not wait: what does not fit is dropped, as a slow line does.
func TestH_DataChannelDropsUDPWhenFull(t *testing.T) {
	channel := new(hSlowChannel)
	dcTunnel := &DCTunnel{raw: channel, logger: benchLogger{}, readBuf: 4096}
	dcTunnel.limitQueue(channel)
	for _, message := range []byte{tunnel.MsgUDP, tunnel.MsgUDPReply} {
		for range 4096 { // 5 MB
			dcTunnel.SendData(tunnel.EncodeFrame(1, message, make([]byte, 1200)))
		}
	}
	require.LessOrEqual(t, channel.BufferedAmount(), uint64(hFlowHighWater+4096))
	channel.drain()
	dcTunnel.SendData(tunnel.EncodeFrame(1, tunnel.MsgUDP, make([]byte, 1200)))
	require.NotZero(t, channel.BufferedAmount())
}
