package option

import (
	"net/netip"

	"github.com/sagernet/sing/common/json/badoption"
)

// DHCPServerServiceOptions are of a DHCPv4 server for the devices on one interface.
type DHCPServerServiceOptions struct {
	Interface string `json:"interface"`
	// Address is the address of this device on that interface, with the size of the network. The
	// interface gets it while the service runs, when it does not have it.
	Address netip.Prefix `json:"address"`
	// RangeStart is the first address to hand out: the one after Address when empty.
	RangeStart *badoption.Addr `json:"range_start,omitempty"`
	// MaxClients is how many addresses to hand out.
	MaxClients uint16                         `json:"max_clients,omitempty"`
	LeaseTime  badoption.Duration             `json:"lease_time,omitempty"`
	DNS        badoption.Listable[netip.Addr] `json:"dns,omitempty"`
}
