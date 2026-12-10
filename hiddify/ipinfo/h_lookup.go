package ipinfo

import (
	"context"
	"fmt"
	"math/rand"
	"net/netip"
	"strings"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	N "github.com/sagernet/sing/common/network"
)

// lookupProviders are the providers that also answer for an IP given in the URL, not only for
// the address the request comes from. Each builds the provider for one IP; the answer is parsed
// as the provider's own "my IP" answer is.
var lookupProviders = []func(ip string) Provider{
	func(ip string) Provider { return &IpWhoIsProvider{BaseProvider{URL: "http://ipwho.is/" + ip}} },
	func(ip string) Provider { return &IpApiProvider{BaseProvider{URL: "http://ip-api.com/json/" + ip}} },
	func(ip string) Provider {
		return &IpInfoIoProvider{BaseProvider{URL: "https://ipinfo.io/" + ip + "/json"}}
	},
	func(ip string) Provider {
		return &IpApiCoProvider{BaseProvider{URL: "https://ipapi.co/" + ip + "/json/", UserAgent: "curl/8.7.1"}}
	},
	func(ip string) Provider { return &IpSbProvider{BaseProvider{URL: "https://api.ip.sb/geoip/" + ip}} },
	func(ip string) Provider { return &CountryIsProvider{BaseProvider{URL: "https://api.country.is/" + ip}} },
	func(ip string) Provider {
		return &FreeIpApiProvider{BaseProvider{URL: "https://free.freeipapi.com/api/json/" + ip}}
	},
	func(ip string) Provider {
		return &ReallyFreeGeoIPProvider{BaseProvider{URL: "https://reallyfreegeoip.org/json/" + ip}}
	},
}

// LookupIP asks the providers, through detour, where ip is: the IP info of an address other than
// the one detour exits from, such as the server a proxy connects to. Asked through the proxy,
// neither the network the device is on nor the provider learns which servers the device uses.
// An answer counts only when it has a country and is about ip: a provider that ignores the
// address in its URL answers for the exit instead.
func LookupIP(logger log.Logger, ctx context.Context, detour N.Dialer, ip netip.Addr) (*IpInfo, error) {
	ip = ip.Unmap()
	address := ip.String()
	var lastErr error
	start := rand.Intn(len(lookupProviders))
	for i := range lookupProviders {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		provider := lookupProviders[(start+i)%len(lookupProviders)](address)
		tryCtx, cancel := context.WithTimeout(ctx, C.TCPTimeout)
		info, _, err := provider.GetIPInfo(tryCtx, detour)
		cancel()
		if err == nil {
			err = checkLookup(info, ip)
		}
		if err != nil {
			logger.Debug("IP info of ", address, " from ", provider.GetName(), ": ", err)
			lastErr = err
			continue
		}
		info.IP = address
		info.CountryCode = strings.ToUpper(info.CountryCode)
		return info, nil
	}
	return nil, fmt.Errorf("unable to look up IP info of %s: %w", address, lastErr)
}

// checkLookup says why info is no answer about ip.
func checkLookup(info *IpInfo, ip netip.Addr) error {
	if info == nil || len(info.CountryCode) != 2 {
		return fmt.Errorf("no country in the answer")
	}
	if info.IP == "" {
		return nil
	}
	answered, err := netip.ParseAddr(info.IP)
	if err != nil || answered.Unmap() != ip {
		return fmt.Errorf("answered for %s instead", info.IP)
	}
	return nil
}
