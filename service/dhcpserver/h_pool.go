// Package dhcpserver is a DHCPv4 server for the network behind a router.
package dhcpserver

import (
	"hash/fnv"
	"net/netip"
	"time"

	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	defaultMaxClients = 100
	defaultLeaseTime  = 12 * time.Hour
	minLeaseTime      = time.Minute
	offerTime         = time.Minute
	declinedTime      = 10 * time.Minute
)

type macAddress [6]byte

type lease struct {
	client  macAddress
	expires time.Time
}

// pool is the addresses to hand out. A device keeps its address as long as no other one needs it, and
// its first one comes from its MAC address, so that it gets the same one after a restart.
type pool struct {
	start   netip.Addr
	size    uint32
	self    netip.Addr
	leases  map[netip.Addr]lease
	clients map[macAddress]netip.Addr
}

func addressAt(start netip.Addr, offset uint32) netip.Addr {
	value := start.As4()
	number := uint32(value[0])<<24 | uint32(value[1])<<16 | uint32(value[2])<<8 | uint32(value[3])
	number += offset
	return netip.AddrFrom4([4]byte{byte(number >> 24), byte(number >> 16), byte(number >> 8), byte(number)})
}

func offsetOf(start, address netip.Addr) uint32 {
	a, b := start.As4(), address.As4()
	return (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) -
		(uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3]))
}

func newPool(options option.DHCPServerServiceOptions) (*pool, error) {
	prefix := options.Address
	if !prefix.IsValid() || !prefix.Addr().Is4() {
		return nil, E.New("missing IPv4 address with the size of its network, such as 192.168.200.1/24")
	}
	if prefix.Bits() < 8 || prefix.Bits() > 30 {
		return nil, E.New("network of ", prefix, " is too large or too small for a DHCP server")
	}
	network := prefix.Masked().Addr()
	broadcast := addressAt(network, 1<<(32-prefix.Bits())-1)
	self := prefix.Addr()
	if self == network || self == broadcast {
		return nil, E.New(prefix, " is the address of the network itself, not of a device in it")
	}
	start := self.Next()
	if options.RangeStart != nil {
		start = options.RangeStart.Build(start)
	}
	if !prefix.Contains(start) || start == network || start == broadcast {
		return nil, E.New("range_start ", start, " is not an address of a device in ", prefix.Masked())
	}
	size := uint32(options.MaxClients)
	if size == 0 {
		size = defaultMaxClients
		// a default fits the network, a number of the user's has to
		size = min(size, offsetOf(start, broadcast))
	}
	if offsetOf(start, broadcast) < size {
		return nil, E.New("only ", offsetOf(start, broadcast), " addresses from ", start, " in ", prefix.Masked(), ", less than max_clients ", size)
	}
	if size == 1 && start == self {
		return nil, E.New("no address to hand out")
	}
	return &pool{start: start, size: size, self: self, leases: make(map[netip.Addr]lease), clients: make(map[macAddress]netip.Addr)}, nil
}

func (p *pool) contains(address netip.Addr) bool {
	return address.Is4() && address != p.self && offsetOf(p.start, address) < p.size
}

func (p *pool) free(address netip.Addr, client macAddress, now time.Time) bool {
	if !p.contains(address) {
		return false
	}
	current, found := p.leases[address]
	return !found || current.client == client || !current.expires.After(now)
}

// take gives address to client for duration, and says whether it could.
func (p *pool) take(address netip.Addr, client macAddress, duration time.Duration, now time.Time) bool {
	if !p.free(address, client, now) {
		return false
	}
	if previous, found := p.leases[address]; found && previous.client != client {
		delete(p.clients, previous.client)
	}
	if old, found := p.clients[client]; found && old != address {
		delete(p.leases, old)
	}
	p.clients[client] = address
	p.leases[address] = lease{client, now.Add(duration)}
	return true
}

// offer reserves an address for client: its own, else the one it asks for, else a free one.
func (p *pool) offer(client macAddress, requested netip.Addr, now time.Time) (netip.Addr, bool) {
	if own, found := p.clients[client]; found && p.leases[own].client == client {
		if p.leases[own].expires.Before(now.Add(offerTime)) {
			p.leases[own] = lease{client, now.Add(offerTime)}
		}
		return own, true
	}
	if requested.IsValid() && p.take(requested, client, offerTime, now) {
		return requested, true
	}
	hash := fnv.New32a()
	hash.Write(client[:])
	first := hash.Sum32() % p.size
	// an address nobody had before one whose device may come back
	for _, used := range []bool{false, true} {
		for i := range p.size {
			address := addressAt(p.start, (first+i)%p.size)
			if _, found := p.leases[address]; found == used && p.take(address, client, offerTime, now) {
				return address, true
			}
		}
	}
	return netip.Addr{}, false
}

// release frees the address of client, which stays its own until another device needs it.
func (p *pool) release(client macAddress, now time.Time) {
	if address, found := p.clients[client]; found {
		p.leases[address] = lease{client, now}
	}
}

// decline keeps an address that the client found in use by another device from being handed out.
func (p *pool) decline(client macAddress, address netip.Addr, now time.Time) {
	if p.clients[client] == address && address.IsValid() {
		delete(p.clients, client)
		p.leases[address] = lease{expires: now.Add(declinedTime)}
	}
}
