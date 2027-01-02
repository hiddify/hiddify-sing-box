//go:build !linux || android

package dhcpserver

import (
	"context"
	"net"
	"net/netip"
	"os"
)

const supported = false

func prepareInterface(string, netip.Prefix) (func(), error) {
	return nil, os.ErrInvalid
}

func listen(context.Context, context.Context, string, int) (net.PacketConn, error) {
	return nil, os.ErrInvalid
}

func findServer(context.Context, string) (netip.Addr, error) {
	return netip.Addr{}, os.ErrInvalid
}
