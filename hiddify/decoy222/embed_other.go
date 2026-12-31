//go:build !unix && !windows

package decoy222

import (
	"context"
	"net"
	"syscall"

	E "github.com/sagernet/sing/common/exceptions"
)

func NewEmbedConn(context.Context, net.Conn, *Option, func(ctx context.Context) (net.Conn, error)) (net.Conn, error) {
	return nil, E.New("Decoy222 embed: not supported on this OS")
}

func setSocketTTL(syscall.RawConn, bool, int) error {
	return E.New("Decoy222: not supported on this OS")
}
