package http

import "net/http"

// CloudflareProtocol is the protocol of the CONNECT-IP tunnels of Cloudflare's WARP and the clients made for it. Over
// HTTP/2 they send a plain CONNECT, and the protocol in a header.
const (
	CloudflareProtocol       = "cf-connect-ip"
	cloudflareProtocolHeader = "Cf-Connect-Proto"
)

func (s *Server) cloudflareProtocol(request *http.Request) string {
	if protocol := request.Header.Get(cloudflareProtocolHeader); s.tunnels[protocol] != nil {
		return protocol
	}
	return ""
}

// ForbiddenTunnel is a TunnelHandler whose clients have a key and no password: 403 answers one that is not known, as a
// 401 would ask it for a password.
type ForbiddenTunnel interface {
	ForbidsUnknown()
}

func hasOwnReject(handler TunnelHandler) bool {
	_, forbids := handler.(ForbiddenTunnel)
	return forbids
}
