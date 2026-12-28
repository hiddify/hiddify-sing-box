package dialer

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/decoy222"
	"github.com/sagernet/sing-box/hiddify/linkspread"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

// H: network_strategy "spread": TCP connections to the internet are spread over all the device's
// links, by hiddify/linkspread. Everything else (UDP, ICMP, local addresses, or a device with one
// link) goes on as with the default strategy.

type hSpreadManager interface {
	SpreadPool() *linkspread.Pool
	SpreadLinks() []linkspread.Link
}

type withoutSpreadKey struct{}

// ContextWithoutSpread keeps the connections dialed with the context on the default link: the TCP
// connection that controls a UDP association, as the UDP itself is never spread and servers take
// it only from the address the TCP connection came from.
func ContextWithoutSpread(ctx context.Context) context.Context {
	return context.WithValue(ctx, withoutSpreadKey{}, true)
}

type hSpread struct {
	manager hSpreadManager
	// dialer is the default dialer without the binding to the default interface: on Linux an
	// unprivileged process may bind a socket to an interface only once.
	dialer net.Dialer
}

// dial returns false when the connection is not one to spread.
func (s *hSpread) dial(ctx context.Context, d *DefaultDialer, network string, destination M.Socksaddr, addresses []netip.Addr, fallbackDelay time.Duration) (net.Conn, bool, error) {
	if ctx.Value(withoutSpreadKey{}) != nil {
		return nil, false, nil
	}
	if N.NetworkName(network) != N.NetworkTCP || !common.All(addresses, linkspread.Spreadable) {
		return nil, false, nil
	}
	reachable := func(link linkspread.Link) []netip.Addr {
		return common.Filter(addresses, func(address netip.Addr) bool {
			if address.Unmap().Is4() {
				return link.IPv4
			}
			return link.IPv6
		})
	}
	links := common.Filter(s.manager.SpreadLinks(), func(link linkspread.Link) bool {
		return len(reachable(link)) > 0
	})
	if len(links) < 2 {
		return nil, false, nil
	}
	conn, err := s.manager.SpreadPool().Dial(ctx, links, destination, fallbackDelay, func(ctx context.Context, link linkspread.Link) (net.Conn, error) {
		dialer := decoy222.ProbeDialer(ctx, s.dialer)
		// a connection is bound to the default link as well: with a TUN up it would enter the TUN
		dialer.Control = control.Append(dialer.Control, control.BindToInterface(nil, link.Name, link.Index))
		linkAddresses := reachable(link)
		return N.DialParallel(ctx, &interfaceDialer{parent: d, dialer: dialer, interfaceIndex: link.Index},
			network, destination, linkAddresses, linkAddresses[0].Is6(), fallbackDelay)
	})
	if errors.Is(err, syscall.EPERM) {
		return nil, false, nil // some Android kernels let no app bind to an interface
	}
	return conn, true, err
}

// hNewSpread takes the strategy "spread" out of the options: the rest of the dialer then works with
// the default strategy.
func hNewSpread(manager adapter.NetworkManager, options *option.DialerOptions, defaults *adapter.NetworkOptions) (*hSpread, error) {
	isSpread := func(strategy *C.NetworkStrategy) bool {
		return strategy != nil && *strategy == C.NetworkStrategySpread
	}
	own := isSpread((*C.NetworkStrategy)(options.NetworkStrategy))
	spread := own
	hasTypes := len(options.NetworkType) > 0 || len(options.FallbackNetworkType) > 0
	if options.NetworkStrategy == nil && !hasTypes && isSpread(defaults.NetworkStrategy) {
		spread = true
		hasTypes = len(defaults.NetworkType) > 0 || len(defaults.FallbackNetworkType) > 0
	}
	if own {
		options.NetworkStrategy = nil
	}
	if isSpread(defaults.NetworkStrategy) {
		defaults.NetworkStrategy = nil
	}
	if !spread {
		return nil, nil
	}
	if hasTypes {
		return nil, E.New("`network_strategy` \"spread\" uses every network, it is conflict with `network_type` and `fallback_network_type`")
	}
	if options.TCPFastOpen {
		return nil, nil // opens with its first write, too late to try another link
	}
	spreadManager, isSpreadManager := manager.(hSpreadManager)
	if !isSpreadManager {
		return nil, nil
	}
	return &hSpread{manager: spreadManager}, nil
}
