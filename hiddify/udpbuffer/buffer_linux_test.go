package udpbuffer

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

type wrapped struct{ net.PacketConn }

func (w wrapped) Upstream() any { return w.PacketConn }

// The socket is found under what wraps it, and a connection without one is left alone.
func TestH_Grow(t *testing.T) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer conn.Close()
	_ = conn.SetReadBuffer(4096)
	size := func() (size int) {
		raw, err := conn.SyscallConn()
		require.NoError(t, err)
		raw.Control(func(fd uintptr) { size, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF) })
		return
	}
	before := size()
	Grow(wrapped{conn})
	require.Greater(t, size(), before)
	Grow(nil)
	Grow(struct{}{})
}
