package tcpcc

import (
	"syscall"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/unix"
)

const slowInside = false

func set(conn syscall.RawConn, algorithm string) error {
	return control.Raw(conn, func(fd uintptr) error {
		if err := unix.SetsockoptString(int(fd), unix.IPPROTO_TCP, unix.TCP_CONGESTION, algorithm); err != nil {
			return E.Cause(err, "tcp_congestion ", algorithm)
		}
		return nil
	})
}
