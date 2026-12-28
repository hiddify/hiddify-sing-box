package mieru

import (
	"net"
	"net/netip"

	"github.com/sagernet/sing-box/hiddify/tcpcc"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/control"

	mieruserver "github.com/enfein/mieru/v3/apis/server"
	"github.com/enfein/mieru/v3/pkg/sockopts"
	"google.golang.org/protobuf/proto"
)

// hSetServerListener gives mieru's TCP listener, which it opens itself, the congestion control every other inbound
// has: with the system's (Cubic) a line that loses 1 % of the packets at 60 ms got 6 of 320 Mbit/s.
//
// It also listens on every address, IPv4 and IPv6, when it is not told which: what "::" means too.
func hSetServerListener(config *mieruserver.ServerConfig, options option.ListenOptions) {
	if listen := options.Listen.Build(netip.IPv6Unspecified()); listen != netip.IPv6Unspecified() {
		config.Config.ListenIPAddress = proto.String(listen.String())
	}
	config.StreamListenerFactory = &net.ListenConfig{
		Control: control.Append(control.Func(sockopts.DefaultListenerControl()), tcpcc.Control(options.TCPCongestion)),
	}
}
