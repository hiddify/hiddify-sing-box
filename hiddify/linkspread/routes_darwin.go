package linkspread

import (
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// macOS keeps a default route for every link, those of the links that are not the primary one
// scoped to their interface (RTF_IFSCOPE), which is what a bound socket uses.
func defaultRoutes() (map[int]bool, map[int]bool, error) {
	rib, err := route.FetchRIB(unix.AF_UNSPEC, route.RIBTypeRoute, 0)
	if err != nil {
		return nil, nil, err
	}
	messages, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return nil, nil, err
	}
	ipv4, ipv6 := make(map[int]bool), make(map[int]bool)
	for _, message := range messages {
		routeMessage, isRoute := message.(*route.RouteMessage)
		if !isRoute || routeMessage.Flags&unix.RTF_UP == 0 || routeMessage.Flags&unix.RTF_GATEWAY == 0 ||
			len(routeMessage.Addrs) <= syscall.RTAX_NETMASK {
			continue
		}
		switch destination := routeMessage.Addrs[syscall.RTAX_DST].(type) {
		case *route.Inet4Addr:
			mask, hasMask := routeMessage.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr)
			if destination.IP == [4]byte{} && (!hasMask || mask.IP == [4]byte{}) {
				ipv4[routeMessage.Index] = true
			}
		case *route.Inet6Addr:
			mask, hasMask := routeMessage.Addrs[syscall.RTAX_NETMASK].(*route.Inet6Addr)
			if destination.IP == [16]byte{} && (!hasMask || mask.IP == [16]byte{}) {
				ipv6[routeMessage.Index] = true
			}
		}
	}
	return ipv4, ipv6, nil
}
