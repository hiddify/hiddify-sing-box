//go:build !linux && !windows

package tcpreset

import (
	"context"
	"net"

	E "github.com/sagernet/sing/common/exceptions"
)

// Supported tells whether this system can do it.
const Supported = false

func (o *Options) dial(_ context.Context, _ net.Dialer, address string) (net.Conn, error) {
	if _, err := remoteOf(address); err != nil {
		return nil, err
	}
	return nil, E.New("it needs Linux, Android or Windows")
}
