package xhttp

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
)

// The server took the client's address from X-Forwarded-For, whoever sent the header: a client
// could name any address, and that one was logged and matched by the rules. Now the header counts
// only when it comes from a trusted proxy. Those are the ones in trusted_proxies, or without the
// option the private addresses: that is where a local nginx or a tunnel connects from, and nobody
// on the internet can.

type hTrustedProxies struct {
	prefixes []netip.Prefix // nil: private addresses
	warned   atomic.Bool
}

func hNewTrustedProxies(options option.V2RayXHTTPOptions) *hTrustedProxies {
	proxies := new(hTrustedProxies)
	for _, prefix := range options.TrustedProxies {
		proxies.prefixes = append(proxies.prefixes, prefix.Build(netip.Prefix{}))
	}
	return proxies
}

func (p *hTrustedProxies) trusts(address netip.Addr) bool {
	if len(p.prefixes) == 0 {
		return address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast()
	}
	for _, prefix := range p.prefixes {
		if prefix.Contains(address) {
			return true
		}
	}
	return false
}

// remoteAddr is the address of the client that sent request.
func (p *hTrustedProxies) remoteAddr(request *http.Request, logger logger.ContextLogger) net.Addr {
	peer := M.ParseSocksaddr(request.RemoteAddr).Unwrap()
	if !peer.IsIP() {
		peer = M.Socksaddr{Addr: netip.IPv4Unspecified()}
	}
	peer.Addr = peer.Addr.WithZone("")
	client := peer
	if forwarded := request.Header.Values("X-Forwarded-For"); len(forwarded) > 0 {
		if p.trusts(peer.Addr) {
			client = p.client(peer, strings.Split(strings.Join(forwarded, ","), ","))
		} else if !p.warned.Swap(true) {
			logger.WarnContext(request.Context(), "ignored X-Forwarded-For from ", peer.Addr, ", which is not a trusted proxy: ",
				"the address of that proxy is logged as the client's. If it is your CDN or reverse proxy, add its addresses to `trusted_proxies`")
		}
	}
	if request.ProtoMajor == 3 {
		return client.UDPAddr()
	}
	return client.TCPAddr()
}

// client reads the addresses that each proxy on the way added after the ones it got, so the last
// one that is not a trusted proxy is the client. What comes before it is only what that client
// says. Its port is not known: that of the proxy stays.
func (p *hTrustedProxies) client(peer M.Socksaddr, forwarded []string) M.Socksaddr {
	client := peer
	for i := len(forwarded) - 1; i >= 0; i-- {
		address, valid := hParseForwarded(forwarded[i])
		if !valid {
			break
		}
		client.Addr = address
		if !p.trusts(address) {
			break
		}
	}
	return client
}

// hParseForwarded reads one entry of the header: an address, which some proxies write with a port.
func hParseForwarded(entry string) (netip.Addr, bool) {
	entry = strings.TrimSpace(entry)
	address, err := netip.ParseAddr(strings.Trim(entry, "[]"))
	if err != nil {
		addressPort, portErr := netip.ParseAddrPort(entry)
		if portErr != nil {
			return netip.Addr{}, false
		}
		address = addressPort.Addr()
	}
	return address.Unmap().WithZone(""), true
}
