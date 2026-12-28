package shadowquic

import (
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// A datagram names its UDP session by an id that the server announces on the session's control
// stream, and may overtake the announcement. It is kept for a moment then, on both sides (serverConn.feed). A datagram that arrives after its session closed has an unknown id too,
// one that is never announced: each waited in a goroutine of its own until the connection ended,
// so every closed video or call left hundreds behind.
const (
	maxPendingPerID   = 32
	maxPendingPackets = 256 // of all ids together
	maxPendingAge     = 3 * time.Second
	// unknownIDTimeout is for a stream (UDP over streams), which waits for its id
	unknownIDTimeout = 10 * time.Second
)

type heldPackets struct {
	since    time.Time
	payloads [][]byte
}

// pendingPackets are the datagrams a connection holds for ids not announced yet. The lock of the
// connection guards it.
type pendingPackets struct {
	ids   map[uint16]*heldPackets
	count int
}

// deliverOrHold hands payload to the session id belongs to, or keeps it until the id is announced.
func (c *clientQUICConnection) deliverOrHold(id uint16, payload []byte) {
	c.access.Lock()
	if message := c.receiveIDs[id]; message != nil && message.conn != nil {
		conn, address := message.conn, message.address
		c.access.Unlock()
		conn.deliver(payload, address)
		return
	}
	c.pending.hold(id, payload)
	c.access.Unlock()
}

func (pending *pendingPackets) hold(id uint16, payload []byte) {
	held := pending.ids[id]
	if held == nil || time.Since(held.since) > maxPendingAge {
		for old, it := range pending.ids {
			if time.Since(it.since) > maxPendingAge {
				pending.count -= len(it.payloads)
				delete(pending.ids, old)
			}
		}
		if pending.count >= maxPendingPackets {
			return
		}
		if pending.ids == nil {
			pending.ids = make(map[uint16]*heldPackets)
		}
		held = &heldPackets{since: time.Now()}
		pending.ids[id] = held
	}
	if len(held.payloads) < maxPendingPerID && pending.count < maxPendingPackets {
		held.payloads = append(held.payloads, payload)
		pending.count++
	}
}

// take returns the datagrams held for id, now announced. Old ones are those of another session that
// had the id.
func (pending *pendingPackets) take(id uint16) [][]byte {
	held := pending.ids[id]
	if held == nil {
		return nil
	}
	delete(pending.ids, id)
	pending.count -= len(held.payloads)
	if time.Since(held.since) > maxPendingAge {
		return nil
	}
	return held.payloads
}

// forgetUnnamed drops message, the wait for an id that was not announced in time.
func (c *clientQUICConnection) forgetUnnamed(id uint16, message *controlMessage) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.receiveIDs[id] == message && message.conn == nil {
		delete(c.receiveIDs, id)
	}
}

// deliver queues a packet for the session's reader; a full queue drops it, as UDP does.
func (c *clientPacketConn) deliver(payload []byte, address M.Socksaddr) {
	select {
	case <-c.ctx.Done():
	case c.inputPackets <- packet{data: buf.As(payload), address: address}:
	default:
	}
}
