//go:build !linux

package udpbuffer

import "net"

func force(*net.UDPConn) {}
