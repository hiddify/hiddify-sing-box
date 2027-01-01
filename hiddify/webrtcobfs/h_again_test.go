package webrtcobfs

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

// A client that connects again from the same address and port, as a WireGuard device with a listen_port, gets new keys.
// The server went on with the packet numbers of the time before: after 65536 packets no client could read them, as the
// upper half of a number is not in the packet and a new stream begins with 0.
func TestH_ConnectsAgainFromTheSamePort(t *testing.T) {
	socket := listen(t)
	server := echoServer(t, socket, "secret")
	local := "127.0.0.1:0"
	for range 3 {
		conn, err := net.ListenPacket("udp", local)
		require.NoError(t, err)
		local = conn.LocalAddr().String()
		client := NewClient(conn, "secret")
		for _, size := range []int{100, 600, 1200} {
			exchange(t, client, socket.LocalAddr(), size)
		}
		require.NoError(t, client.Close())
		// as many packets as a download of 80 MB has
		media := &server.session(netip.MustParseAddrPort(local)).media
		atomic.AddUint64(&media.videoExtSeq, 1<<16)
		atomic.AddUint64(&media.audioExtSeq, 1<<16)
	}
}
