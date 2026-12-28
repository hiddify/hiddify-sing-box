package tcpcc

import (
	"syscall"

	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/sys/windows"
)

// slowInside: BBR2 slows connections inside this machine, from 6.7 Gbit/s to 0.15 in a test on Windows 11.
const slowInside = true

// tcpCongestionAlgorithm is an option of Winsock that Microsoft does not document. No administrator is needed, and
// Windows takes it only before the socket connects. An older Windows, without BBR2 (it came with 11 22H2), refuses the
// value and the socket keeps the system's.
const tcpCongestionAlgorithm = 12

var algorithms = map[string]int{"cubic": 5, "bbr": 6, "bbr2": 6}

func set(conn syscall.RawConn, algorithm string) error {
	value, known := algorithms[algorithm]
	if !known {
		return E.New("tcp_congestion ", algorithm, ": Windows has bbr and cubic")
	}
	return control.Raw(conn, func(fd uintptr) error {
		if err := windows.SetsockoptInt(windows.Handle(fd), windows.IPPROTO_TCP, tcpCongestionAlgorithm, value); err != nil {
			return E.Cause(err, "tcp_congestion ", algorithm)
		}
		return nil
	})
}
