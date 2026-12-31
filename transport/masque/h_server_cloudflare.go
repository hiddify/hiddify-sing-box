package masque

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"time"

	transportHTTP "github.com/sagernet/sing-box/transport/http"
)

// cloudflareTunnel serves the clients of Cloudflare's WARP and those made after them (the masque outbound here, the one
// of Xray-core): they send "cf-connect-ip" with any path, and their HTTP/2 packets have no context ID.
type cloudflareTunnel struct {
	*Server
}

// Cloudflare is the handler of transportHTTP.CloudflareProtocol.
func (s *Server) Cloudflare() transportHTTP.TunnelHandler {
	return cloudflareTunnel{s}
}

func (t cloudflareTunnel) NewTunnelRequest(ctx context.Context, request transportHTTP.TunnelRequest) {
	t.serveTunnel(ctx, request, true)
}

func (cloudflareTunnel) ForbidsUnknown() {}

// MatchTunnelPath takes any path: the clients choose it, and the key is what decides.
func (cloudflareTunnel) MatchTunnelPath(*url.URL) bool { return true }

// takeOver ends the tunnels that user has in pool and returns the address that gets free, when there is none. A device
// that changed its network connects again before the server knows that its last tunnel is gone, and has one address: it
// was refused until that tunnel was idle for long enough.
func (s *Server) takeOver(ctx context.Context, user string, pool *addressPool) (netip.Addr, bool) {
	if user == "" {
		return netip.Addr{}, false
	}
	var before []*serverSession
	s.access.RLock()
	for address, session := range s.addresses {
		if session.user == user && pool.prefix.Contains(address) {
			before = append(before, session)
		}
	}
	s.access.RUnlock()
	timeout := time.NewTimer(takeOverTimeout)
	defer timeout.Stop()
	for _, session := range before {
		session.cancel(net.ErrClosed)
		select {
		case <-session.released:
		case <-timeout.C:
			return netip.Addr{}, false
		case <-ctx.Done():
			return netip.Addr{}, false
		}
	}
	return pool.allocate(user)
}

const takeOverTimeout = 3 * time.Second
