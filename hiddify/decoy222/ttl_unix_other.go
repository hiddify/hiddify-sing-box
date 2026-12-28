//go:build unix && !linux

package decoy222

import (
	"syscall"
	"time"
)

// waitWritten gives the first write 1 ms to leave the socket. These systems do not tell whether it has.
func waitWritten(syscall.RawConn) bool {
	time.Sleep(time.Millisecond)
	return true
}
