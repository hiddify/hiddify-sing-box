package linkspread

import (
	"github.com/sagernet/netlink"

	"golang.org/x/sys/unix"
)

func defaultRoutes() (map[int]bool, map[int]bool, error) {
	ipv4, err := defaultRoutesOf(netlink.FAMILY_V4)
	if err != nil {
		return nil, nil, err
	}
	ipv6, err := defaultRoutesOf(netlink.FAMILY_V6)
	if err != nil {
		ipv6 = nil // IPv6 is turned off in the kernel
	}
	return ipv4, ipv6, nil
}

func defaultRoutesOf(family int) (map[int]bool, error) {
	// the main table alone: the TUN's own route, and those of most other VPNs, are in others
	routes, err := netlink.RouteListFiltered(family, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, err
	}
	links := make(map[int]bool)
	for _, route := range routes {
		if route.Dst != nil {
			if ones, _ := route.Dst.Mask.Size(); ones != 0 {
				continue
			}
		}
		if route.Type != unix.RTN_UNICAST {
			continue
		}
		if route.LinkIndex > 0 {
			links[route.LinkIndex] = true
		}
		for _, hop := range route.MultiPath {
			links[hop.LinkIndex] = true
		}
	}
	return links, nil
}
