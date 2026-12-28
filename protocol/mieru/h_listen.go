package mieru

import (
	"net"

	"github.com/sagernet/sing-box/hiddify/tcpcc"
	"github.com/sagernet/sing/common/control"

	mieruserver "github.com/enfein/mieru/v3/apis/server"
	"github.com/enfein/mieru/v3/pkg/sockopts"
)

// hSetServerListener gives mieru's TCP listener, which it opens itself, the congestion control every other inbound
// has: with the system's (Cubic) a line that loses 1 % of the packets at 60 ms got 6 of 320 Mbit/s.
func hSetServerListener(config *mieruserver.ServerConfig, congestion string) {
	config.StreamListenerFactory = &net.ListenConfig{
		Control: control.Append(control.Func(sockopts.DefaultListenerControl()), tcpcc.Control(congestion)),
	}
}
