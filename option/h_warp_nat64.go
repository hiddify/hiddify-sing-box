package option

import "github.com/sagernet/sing/common/json/badoption"

// WARPNAT64Options route the WARP peer of an endpoint behind a detour through a public NAT64, so
// Cloudflare sees the NAT64's IPv4 address and not the detour's (WireGuard in MASQUE, and in mode
// masque MASQUE in MASQUE).
type WARPNAT64Options struct {
	// Mode is "off", "auto" (the NAT64s that answer, then the peer directly) or "only" (never
	// directly). Empty is "only" when countries or prefixes are set, "off" otherwise.
	Mode string `json:"mode,omitempty"`
	// Countries are the built-in NAT64s to use, by country code (NL, GB, FI, US).
	Countries badoption.Listable[string] `json:"countries,omitempty"`
	// Prefixes are NAT64 /96 prefixes to use, after those of countries.
	Prefixes badoption.Listable[string] `json:"prefixes,omitempty"`
	// ProbeTimeout bounds the probe of each NAT64 through the detour; 4s by default.
	ProbeTimeout badoption.Duration `json:"probe_timeout,omitempty"`
	// ProbeAddress is the IPv4 address and TCP port the probe connects to through each NAT64;
	// 1.1.1.1:443 by default.
	ProbeAddress string `json:"probe_address,omitempty"`
	// MTU caps the tunnel's MTU while a NAT64 is used (IPv6 costs 20 bytes more); 1200 by default.
	MTU uint32 `json:"mtu,omitempty"`
}
