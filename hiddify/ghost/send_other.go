//go:build !unix && !windows

package ghost

import (
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

func sendUrgent(syscall.RawConn, []byte) (int, error) {
	return 0, E.New("ghost is not supported on this system")
}
