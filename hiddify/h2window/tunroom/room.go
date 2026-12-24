// Package tunroom has the connections of WireGuard and the other tunnels share the memory with all other
// protocols. Importing it is enough.
package tunroom

import (
	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing-tun"
)

// first is what sing-tun's connections start with.
const (
	first = 64 << 10
	most  = 4 << 20
)

func init() {
	tun.HNewReceiveRoom = func() tun.HReceiveRoom {
		streams := h2window.NewRoom(first, most)
		if streams == nil {
			return nil
		}
		return room{streams}
	}
}

type room struct{ streams *h2window.Streams }

func (r room) Grow(read, from, to uint64) uint64 {
	return uint64(r.streams.Grow(0, int64(read), int64(from), int64(to)))
}

func (r room) Close() { r.streams.Close() }
