package listener

import "net/netip"

// hPrivateSource says whether address is on the local network: this device, a private or a
// link-local address. Carrier-grade NAT (100.64.0.0/10) is not: other customers of a provider are
// there.
func hPrivateSource(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast()
}
