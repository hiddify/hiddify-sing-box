//go:build !linux

package tlsspoof

import (
	"net"

	E "github.com/sagernet/sing/common/exceptions"
)

// FakeTTLSupported reports whether this platform has fake-ttl (Linux and Android: vmsplice).
const FakeTTLSupported = false

// WriteFakeTTL is only on Linux and Android.
func WriteFakeTTL(conn net.Conn, fake []byte, b []byte, ttl int) (int, error) {
	return 0, E.New("fake-ttl: not supported on this platform")
}
