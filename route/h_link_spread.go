package route

import (
	"net"

	"github.com/sagernet/sing-box/adapter"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/hiddify/linkspread"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
)

// H: the links that network_strategy "spread" uses (see common/dialer/h_spread.go).

type hSpreadState struct {
	pool   *linkspread.Pool
	routes linkspread.Routes
}

func (r *NetworkManager) hStartSpread(scope *adapter.Scope) {
	callback := r.interfaceFinder.RegisterInterfaceUpdateCallback(func(interfaces []control.Interface) {
		r.hSpread.routes.Reset()
		r.hSpread.pool.LinksChanged(func(index int) bool {
			return common.Any(interfaces, func(it control.Interface) bool {
				return it.Index == index && it.Flags&net.FlagUp != 0
			})
		})
	})
	scope.Add(func() error {
		r.interfaceFinder.UnregisterInterfaceUpdateCallback(callback)
		return nil
	})
}

func (r *NetworkManager) SpreadPool() *linkspread.Pool {
	return r.hSpread.pool
}

// SpreadLinks returns the links to the internet, without the TUN.
func (r *NetworkManager) SpreadLinks() []linkspread.Link {
	if r.interfaceMonitor == nil {
		return nil
	}
	mine := r.interfaceMonitor.MyInterfaces()
	defaultInterface := r.interfaceMonitor.DefaultInterface()
	newLink := func(iif control.Interface) (linkspread.Link, bool) {
		if !linkspread.Usable(iif) || common.Contains(mine, iif.Name) {
			return linkspread.Link{}, false
		}
		link := linkspread.Link{
			Name:    iif.Name,
			Index:   iif.Index,
			Default: defaultInterface != nil && iif.Index == defaultInterface.Index,
		}
		link.IPv4, link.IPv6 = linkspread.Families(iif)
		return link, link.IPv4 || link.IPv6
	}
	var links []linkspread.Link
	if r.platformInterface != nil && r.platformInterface.UsePlatformNetworkInterfaces() {
		// the platform lists the networks with internet, and nothing else
		for _, iif := range r.networkInterfaces.Load() {
			if iif.Type == C.InterfaceTypeOther {
				continue
			}
			if link, usable := newLink(iif.Interface); usable {
				links = append(links, link)
			}
		}
		return links
	}
	ipv4, ipv6, err := r.hSpread.routes.Load()
	if err != nil {
		return nil
	}
	for _, iif := range r.interfaceFinder.Interfaces() {
		link, usable := newLink(iif)
		if !usable {
			continue
		}
		link.IPv4 = link.IPv4 && ipv4[link.Index]
		link.IPv6 = link.IPv6 && ipv6[link.Index]
		if link.IPv4 || link.IPv6 {
			links = append(links, link)
		}
	}
	return links
}
