// Package udpbuffer gives a UDP socket room for what arrives in bursts. The system's own 200 KB are full after a few
// milliseconds of a fast download, and what comes then is lost.
package udpbuffer

import (
	"net"

	"github.com/sagernet/sing/common"
)

const size = 7 << 20 // as quic-go asks for

// Grow enlarges the buffers of the UDP socket under conn, if there is one. quic-go does so for a socket that it sees
// itself, not for one under a mask.
func Grow(conn any) {
	socket, ok := common.Cast[*net.UDPConn](conn)
	if !ok {
		return
	}
	_ = socket.SetReadBuffer(size) // the system may allow less
	_ = socket.SetWriteBuffer(size)
	force(socket)
}
