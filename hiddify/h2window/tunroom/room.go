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
	tun.HNewReceiveRoom = func(waits func() uint64) tun.HReceiveRoom {
		streams := h2window.NewRoom(first, most, func() int64 { return int64(waits()) })
		if streams == nil {
			return nil
		}
		return room{streams}
	}
}

type room struct{ streams *h2window.Streams }

func (r room) Grow(read, from, to uint64) uint64 {
	return uint64(r.streams.Grow(int64(read), int64(from), int64(to)))
}

func (r room) Arrived(n uint64) { r.streams.Arrived(int64(n)) }

func (r room) Close() { r.streams.Close() }
