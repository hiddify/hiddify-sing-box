//go:build !linux && !windows

package tcpcc

import (
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

const slowInside = false

func set(_ syscall.RawConn, algorithm string) error {
	return E.New("tcp_congestion ", algorithm, ": only Linux, Android and Windows let an app choose")
}
