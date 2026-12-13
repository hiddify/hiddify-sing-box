// Package nat64 reaches IPv4 addresses through public NAT64 gateways.
//
// A NAT64 translates IPv6 packets sent to an address of its /96 prefix into IPv4 packets to the
// address held in the prefix's low 32 bits (the RFC 6052 /96 layout), from its own IPv4 address.
// WARP places a tunnel's exit in the country of the address that dials it, so a WireGuard tunnel
// dialled through another WARP tunnel would exit in the user's own country; dialled through a
// NAT64 abroad, it exits in the NAT64's country.
//
// The built-in gateways come in tiers, tried in order: within a tier, each device starts at
// another gateway (by a hash of its id), so users spread across them.
package nat64

import (
	"hash/fnv"
	"net/netip"
	"slices"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

// Prefix is a NAT64 /96 prefix, with the country of the gateway when it is a built-in one.
type Prefix struct {
	Net     netip.Prefix
	Country string
}

func (p Prefix) String() string {
	if p.Country == "" {
		return p.Net.String()
	}
	return p.Net.String() + " (" + p.Country + ")"
}

// Embed is the address of v4 through the gateway of p.
func (p Prefix) Embed(v4 netip.Addr) netip.Addr {
	return Embed(p.Net, v4)
}

// Public are the public NAT64 gateways known, in tiers (the same as Aether's).
var Public = [][]Prefix{
	{
		{netip.MustParsePrefix("2a00:1098:2b::1:0:0/96"), "NL"},
		{netip.MustParsePrefix("2a00:1098:2c::5:0:0/96"), "GB"},
	},
	{
		{netip.MustParsePrefix("2a01:4f9:c010:3f02:64::/96"), "FI"},
	},
	{
		{netip.MustParsePrefix("2602:fc59:11:64::/96"), "US"},
		{netip.MustParsePrefix("2602:fc59:b0:64::/96"), "US"},
	},
}

// Embed puts v4 in the low 32 bits of the /96 prefix.
func Embed(prefix netip.Prefix, v4 netip.Addr) netip.Addr {
	bytes := prefix.Masked().Addr().As16()
	four := v4.Unmap().As4()
	copy(bytes[12:], four[:])
	return netip.AddrFrom16(bytes)
}

// ParsePrefix reads an IPv6 /96 prefix; without a length it is /96, and host bits are dropped.
func ParsePrefix(s string) (netip.Prefix, error) {
	text := strings.TrimSpace(s)
	address, bits, hasBits := strings.Cut(text, "/")
	if hasBits && strings.TrimSpace(bits) != "96" {
		return netip.Prefix{}, E.New("NAT64 prefix ", s, " is not a /96")
	}
	addr, err := netip.ParseAddr(strings.Trim(strings.TrimSpace(address), "[]"))
	if err != nil || !addr.Is6() || addr.Is4In6() {
		return netip.Prefix{}, E.New("NAT64 prefix ", s, " is not an IPv6 /96 prefix")
	}
	return netip.PrefixFrom(addr.WithZone(""), 96).Masked(), nil
}

// Countries are the countries of the built-in gateways, in table order.
func Countries() []string {
	var countries []string
	for _, tier := range Public {
		for _, prefix := range tier {
			if !slices.Contains(countries, prefix.Country) {
				countries = append(countries, prefix.Country)
			}
		}
	}
	return countries
}

// CheckCountry reports an error when no built-in gateway is in country.
func CheckCountry(country string) error {
	country = strings.ToUpper(strings.TrimSpace(country))
	if slices.Contains(Countries(), country) {
		return nil
	}
	return E.New("no known NAT64 in ", country, ", only in ", strings.Join(Countries(), ", "), "; name the /96 prefix of one there in prefixes")
}

// Candidates are the gateways to try, in order: the built-in ones (those in countries, all of
// them without countries or prefixes), tier by tier, each tier rotated by seed, then prefixes as
// given. A country without a built-in gateway is an error. Duplicates are dropped.
func Candidates(countries []string, prefixes []netip.Prefix, seed string) ([]Prefix, error) {
	wanted := make(map[string]bool, len(countries))
	for _, country := range countries {
		if err := CheckCountry(country); err != nil {
			return nil, err
		}
		wanted[strings.ToUpper(strings.TrimSpace(country))] = true
	}
	var list []Prefix
	add := func(prefix Prefix) {
		for _, existing := range list {
			if existing.Net == prefix.Net {
				return
			}
		}
		list = append(list, prefix)
	}
	if len(countries) > 0 || len(prefixes) == 0 {
		turn := spread(seed)
		for _, tier := range Public {
			var group []Prefix
			for _, prefix := range tier {
				if len(wanted) == 0 || wanted[prefix.Country] {
					group = append(group, prefix)
				}
			}
			if len(group) == 0 {
				continue
			}
			shift := int(turn % uint64(len(group)))
			for i := range group {
				add(group[(i+shift)%len(group)])
			}
		}
	}
	for _, net := range prefixes {
		net = net.Masked()
		add(Prefix{Net: net, Country: countryOf(net)})
	}
	return list, nil
}

// Promote moves the gateway of last first; the list is copied.
func Promote(list []Prefix, last netip.Prefix) []Prefix {
	promoted := make([]Prefix, 0, len(list))
	for _, prefix := range list {
		if prefix.Net == last {
			promoted = append(promoted, prefix)
		}
	}
	for _, prefix := range list {
		if prefix.Net != last {
			promoted = append(promoted, prefix)
		}
	}
	return promoted
}

// Find is the gateway of list whose prefix holds addr.
func Find(list []Prefix, addr netip.Addr) (Prefix, bool) {
	for _, prefix := range list {
		if prefix.Net.Contains(addr) {
			return prefix, true
		}
	}
	return Prefix{}, false
}

func countryOf(net netip.Prefix) string {
	for _, tier := range Public {
		for _, prefix := range tier {
			if prefix.Net == net {
				return prefix.Country
			}
		}
	}
	return ""
}

// spread is FNV-1a 64 of seed, as Aether's.
func spread(seed string) uint64 {
	hash := fnv.New64a()
	hash.Write([]byte(seed))
	return hash.Sum64()
}
