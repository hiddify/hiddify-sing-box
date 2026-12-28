package decoy222

import (
	"syscall"
	"time"
)

// waitWritten gives the first write 1 ms to leave the socket and reports whether it has. Kernels
// before 4.6 do not tell and count as sent.
func waitWritten(raw syscall.RawConn) bool {
	time.Sleep(time.Millisecond)
	info := tcpInfo(raw)
	return info == nil || info.Notsent_bytes == 0
}
