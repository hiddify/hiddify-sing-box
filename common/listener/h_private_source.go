package listener

import (
	"net"
	"net/netip"
	"slices"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
)

// hPrivateSource says whether address is on the local network: this device, a private or a
// link-local address. Carrier-grade NAT (100.64.0.0/10) is not: other customers of a provider are
// there.
func hPrivateSource(address netip.Addr) bool {
	address = address.Unmap()
	return address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast()
}

// hRefuses says whether nothing from address is taken (private_source_only, allowed_source_ips).
func (l *Listener) hRefuses(address netip.Addr) bool {
	if l.listenOptions.PrivateSourceOnly && !hPrivateSource(address) {
		return true
	}
	allowed := l.listenOptions.AllowedSourceIPs
	if allowed == nil || len(*allowed) == 0 {
		return false
	}
	address = address.Unmap().WithZone("")
	return !slices.ContainsFunc(*allowed, func(prefix netip.Prefix) bool { return prefix.Contains(address) })
}

// hFilterSource drops what comes from a source that is refused, for who reads the socket itself. So a
// server gives it no answer at all.
func (l *Listener) hFilterSource(conn net.PacketConn, err error) (net.PacketConn, error) {
	if err != nil || !l.listenOptions.PrivateSourceOnly && l.listenOptions.AllowedSourceIPs == nil {
		return conn, err
	}
	return &hSourceConn{conn, func(addr net.Addr) bool { return l.hRefuses(M.SocksaddrFromNet(addr).Addr) }}, nil
}

type hSourceConn struct {
	net.PacketConn
	refuses func(addr net.Addr) bool
}

func (c *hSourceConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil || !c.refuses(addr) {
			return n, addr, err
		}
	}
}

// SourceFilter gives the socket itself to sing-quic, which asks refuses on its own: it reads many packets at a time.
func (c *hSourceConn) SourceFilter() (conn net.PacketConn, refuses func(addr net.Addr) bool) {
	return c.PacketConn, c.refuses
}

// hAllowed releases the packets of a batch from sources that are refused, and returns the others.
func (l *Listener) hAllowed(buffers []*buf.Buffer, sources []M.Socksaddr) ([]*buf.Buffer, []M.Socksaddr) {
	n := 0
	for i, buffer := range buffers {
		if l.hRefuses(sources[i].Addr) {
			buffer.Release()
			continue
		}
		buffers[n], sources[n] = buffer, sources[i]
		n++
	}
	return buffers[:n], sources[:n]
}
