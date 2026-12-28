//go:build !linux && !windows

package decoy222

import (
	"context"
	"net"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

const kernelDecoys = false

func newDecoyConn(context.Context, net.Conn, *decoyOption, ProbeFunc) (net.Conn, error) {
	return nil, E.New("Decoy222 works only on Linux, Android and Windows")
}

func closeSilent(context.Context, net.Conn, syscall.RawConn) {}
