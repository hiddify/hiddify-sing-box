package mux

import (
	"net"

	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing-mux"
)

func init() {
	mux.HWrapH2Client = h2window.NewConn
	mux.HWrapYamuxClient = func(conn net.Conn) (net.Conn, func(id uint32, n int), uint32) {
		wrapped := h2window.NewYamuxConn(conn)
		if wrapped == nil {
			return conn, nil, 0
		}
		return wrapped, wrapped.Consumed, h2window.YamuxWindow
	}
}
