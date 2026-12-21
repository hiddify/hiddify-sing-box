// Package sendqueue keeps a send through a detour from holding the WireGuard or AmneziaWG device.
//
// The device sends with its network lock held, and a handshake also with the peer's lock and, at
// Up, the device's state lock: a status read, a reconnect of the bind and the close all wait for
// them. A UDP socket takes a packet or refuses it at once. A detour that carries UDP in a stream
// (VMess, VLESS, Trojan, anything over a multiplexed or TCP connection) blocks the write while
// its stream is stalled, for as long as that lasts: the device was then stuck behind one packet,
// and neither a move to a fallback address nor the close could get through.
//
// So a connection that is not a UDP socket is written by a goroutine of its own, from a queue:
// the bind's send only puts the packet there. When the queue is full the packet is dropped, as a
// socket drops what its buffer cannot take. A UDP socket is written directly, as before.
//
// A write that fails ends the queue: the connection is broken (a detour's stream that ended, a
// detour that closed), and every later send returns that error, so the bind learns it and makes
// its connection again, as it does when a socket refuses a send. The queue used to stop writing
// and go on taking sends as if they went out, dropping them once it was full: the device sent
// into a dead connection, and the bind never heard of it.
package sendqueue

import (
	"net"
	"sync"

	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
)

// Size is how many packets may wait for a detour; about 350 KB of full-size packets.
const Size = 256

// Wrap is conn with sends that return at once: conn itself when it is a UDP socket, a queue in
// front of it otherwise. Closing the result closes conn.
func Wrap(conn net.PacketConn) net.PacketConn {
	if _, isSocket := common.Cast[*net.UDPConn](conn); isSocket {
		return conn
	}
	queued := &queuedConn{
		PacketConn: conn,
		queue:      make(chan packet, Size),
		done:       make(chan struct{}),
	}
	go queued.loop()
	return queued
}

type packet struct {
	buffer *buf.Buffer
	addr   net.Addr
}

type queuedConn struct {
	net.PacketConn
	queue     chan packet
	done      chan struct{} // closed by Close, or by a write that failed
	closeOnce sync.Once
	err       error // why done was closed; set before done is closed
}

func (c *queuedConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	select {
	case <-c.done:
		return 0, c.err
	default:
	}
	buffer := buf.NewSize(len(p))
	common.Must1(buffer.Write(p))
	select {
	case c.queue <- packet{buffer: buffer, addr: addr}:
	default:
		buffer.Release() // the detour does not take them this fast, or not at all
	}
	select {
	case <-c.done: // ended meanwhile: what the loop will not take is released
		c.drain()
	default:
	}
	return len(p), nil
}

func (c *queuedConn) loop() {
	defer c.drain()
	for {
		select {
		case <-c.done:
			return
		case next := <-c.queue:
			_, err := c.PacketConn.WriteTo(next.buffer.Bytes(), next.addr)
			next.buffer.Release()
			if err != nil {
				c.end(err)
				return
			}
		}
	}
}

// end closes the queue with err, once: later sends return it.
func (c *queuedConn) end(err error) {
	c.closeOnce.Do(func() {
		c.err = err
		close(c.done)
	})
}

// drain releases the packets left in the queue once it ended.
func (c *queuedConn) drain() {
	for {
		select {
		case next := <-c.queue:
			next.buffer.Release()
		default:
			return
		}
	}
}

func (c *queuedConn) Close() error {
	c.end(net.ErrClosed)
	return c.PacketConn.Close()
}

func (c *queuedConn) Upstream() any {
	return c.PacketConn
}
