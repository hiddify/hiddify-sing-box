package linkspread

import (
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/control"
)

// routesTTL is how long the default routes read from the system are used.
const routesTTL = 5 * time.Second

// Routes tells which interfaces have a default route, and so reach the internet: a virtual
// machine's, a container's or a mesh VPN's interface has addresses too, but no such route.
type Routes struct {
	access sync.Mutex
	ipv4   map[int]bool
	ipv6   map[int]bool
	err    error
	readAt time.Time
}

func (r *Routes) Reset() {
	r.access.Lock()
	defer r.access.Unlock()
	r.readAt = time.Time{}
}

func (r *Routes) Load() (ipv4 map[int]bool, ipv6 map[int]bool, err error) {
	r.access.Lock()
	defer r.access.Unlock()
	if r.readAt.IsZero() || time.Since(r.readAt) > routesTTL {
		r.ipv4, r.ipv6, r.err = defaultRoutes()
		r.readAt = time.Now()
	}
	return r.ipv4, r.ipv6, r.err
}

// Usable tells whether an interface can be a link at all.
func Usable(iif control.Interface) bool {
	if iif.Flags&net.FlagUp == 0 || iif.Flags&net.FlagLoopback != 0 {
		return false
	}
	// macOS gives the tunnels of its own services (iCloud Private Relay, ...) default routes
	return !C.IsDarwin || !strings.HasPrefix(iif.Name, "utun") && !strings.HasPrefix(iif.Name, "ipsec")
}

// Families tells the address families an interface has an address to reach the internet with.
func Families(iif control.Interface) (ipv4 bool, ipv6 bool) {
	for _, prefix := range iif.Addresses {
		address := prefix.Addr().Unmap()
		if address.IsLinkLocalUnicast() || address.IsLoopback() {
			continue
		}
		if address.Is4() {
			ipv4 = true
		} else if address.IsGlobalUnicast() && !address.IsPrivate() {
			ipv6 = true
		}
	}
	return ipv4, ipv6
}

var sharedAddresses = netip.MustParsePrefix("100.64.0.0/10")

// Spreadable tells whether an address is on the internet, and so is reached over any link. One of
// a local network is on its own link only.
func Spreadable(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsGlobalUnicast() && !address.IsPrivate() && !sharedAddresses.Contains(address)
}
