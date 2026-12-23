package finalmask

import (
	"context"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

// Xray opens every socket with its system dialer, one for the whole process, and gives it the
// socket options of the connection. So a sing-box dialer goes in as an interface name in those
// options, which systemDialer finds the dialer by. The name is different for every dialer: XDRIVE
// shares its HTTP clients between configurations with the same options, and must not send the
// requests of one outbound through the dialer of another.
const dialerNamePrefix = "sing-box dialer "

type socketDialer struct {
	dial   DialFunc
	listen ListenPacketFunc
}

var (
	dialers    sync.Map // name to socketDialer
	lastDialer atomic.Uint64
)

func init() {
	internet.UseAlternativeSystemDialer(&systemDialer{SystemDialer: &internet.DefaultSystemDialer{}})
}

// dialerSockopt is the socket options that stand for dial and listen, for as long as anything
// refers to them.
func dialerSockopt(dial DialFunc, listen ListenPacketFunc) *internet.SocketConfig {
	name := dialerNamePrefix + strconv.FormatUint(lastDialer.Add(1), 10)
	dialers.Store(name, socketDialer{dial, listen})
	sockopt := &internet.SocketConfig{Interface: name}
	runtime.AddCleanup(sockopt, func(name string) { dialers.Delete(name) }, name)
	return sockopt
}

// systemDialer opens sockets with the sing-box dialer the options stand for, and with Xray's own
// system dialer when they stand for none.
type systemDialer struct {
	internet.SystemDialer
}

func (d *systemDialer) Dial(ctx context.Context, source xnet.Address, destination xnet.Destination, sockopt *internet.SocketConfig) (net.Conn, error) {
	if sockopt == nil || !strings.HasPrefix(sockopt.Interface, dialerNamePrefix) {
		return d.SystemDialer.Dial(ctx, source, destination, sockopt)
	}
	defer runtime.KeepAlive(sockopt)
	value, loaded := dialers.Load(sockopt.Interface)
	if !loaded {
		return nil, E.New("final mask: ", sockopt.Interface, " is gone")
	}
	dialer := value.(socketDialer)
	if destination.Network != xnet.Network_UDP {
		return dialer.dial(ctx, N.NetworkTCP, socksaddr(destination))
	}
	conn, address, err := dialUDPFunc(dialer.dial, dialer.listen)(ctx, destination)
	if err != nil {
		return nil, err
	}
	return &xnet.PacketConnWrapper{PacketConn: conn, Dest: address}, nil
}
