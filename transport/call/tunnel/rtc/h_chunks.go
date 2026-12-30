package rtc

import "sync"

// maxUnfinished is what the messages that came in part may hold together. Anybody in the call can send parts, which
// are put together before they are decrypted: without a limit they filled the memory.
const maxUnfinished = 4 << 20

// chunkCost is what the place of a part costs, also of one that never comes.
const chunkCost = 24

type chunkBuf struct {
	chunks [][]byte
	count  int
	size   int
}

func (b *chunkBuf) cost() int { return b.size + len(b.chunks)*chunkCost }

// chunkBufs puts messages together that came in parts.
type chunkBufs struct {
	access     sync.Mutex
	unfinished map[uint16]*chunkBuf
	held       int
}

// add takes part idx of the total ones of message id, and returns the message once it is whole. When the unfinished
// ones would hold too much with it they are all given up, those of its own message too: their parts were lost, or
// are not from a tunnel.
func (c *chunkBufs) add(id uint16, idx, total int, payload []byte) []byte {
	c.access.Lock()
	defer c.access.Unlock()
	buffer := c.unfinished[id]
	more := len(payload)
	if buffer == nil {
		more += total * chunkCost
	}
	if c.unfinished == nil || c.held+more > maxUnfinished {
		c.unfinished, c.held, buffer = make(map[uint16]*chunkBuf), 0, nil
	}
	if buffer == nil {
		buffer = &chunkBuf{chunks: make([][]byte, total)}
		c.unfinished[id] = buffer
		c.held += buffer.cost()
	}
	if idx < len(buffer.chunks) && buffer.chunks[idx] == nil {
		buffer.chunks[idx] = append([]byte{}, payload...)
		buffer.count++
		buffer.size += len(payload)
		c.held += len(payload)
	}
	if buffer.count < len(buffer.chunks) {
		return nil
	}
	delete(c.unfinished, id)
	c.held -= buffer.cost()
	message := make([]byte, 0, buffer.size)
	for _, chunk := range buffer.chunks {
		message = append(message, chunk...)
	}
	return message
}
