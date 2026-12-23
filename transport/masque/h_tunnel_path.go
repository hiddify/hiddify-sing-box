package masque

import (
	"net/url"

	transportHTTP "github.com/sagernet/sing-box/transport/http"
)

var _ transportHTTP.TunnelPathMatcher = (*Server)(nil)

// MatchTunnelPath reports whether the URL is of the server's path template. One that is, but with
// a wrong target, is refused after the password is checked.
func (s *Server) MatchTunnelPath(requestURL *url.URL) bool {
	_, matched, _ := s.template.Match(requestURL)
	return matched
}
