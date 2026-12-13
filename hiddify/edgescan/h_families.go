package edgescan

import (
	"context"
	"net/netip"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
)

// LocalFamilies reports the address families of the default interface, as the scans draw their
// candidates from (see DetectNetwork), without a trace: both when the platform does not report
// the interface or its addresses.
func LocalFamilies(ctx context.Context) (ipv4, ipv6 bool) {
	if networkManager := service.FromContext[adapter.NetworkManager](ctx); networkManager != nil {
		if defaultInterface := networkManager.DefaultNetworkInterface(); defaultInterface != nil {
			return addressFamilies(defaultInterface.Addresses)
		}
	}
	return true, true
}

// errNoIPv6 is the error of a last way over IPv6 on a network without it.
var errNoIPv6 = E.New("the default interface has no IPv6 address")

// familyUsable fails an IPv6 target when the default interface has IPv4 addresses and no IPv6
// one: the probe cannot get an answer there. An IPv4 target always passes: a network that shows
// only IPv6 may carry IPv4 through its translation (464XLAT).
func familyUsable(ctx context.Context, target netip.AddrPort) error {
	if target.Addr().Unmap().Is4() {
		return nil
	}
	if _, ipv6 := LocalFamilies(ctx); !ipv6 {
		return errNoIPv6
	}
	return nil
}
