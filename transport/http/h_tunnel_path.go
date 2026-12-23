package http

import (
	"net/http"
	"net/url"
)

// TunnelPathMatcher is a TunnelHandler that serves some paths only. A request for another path
// is answered as any page that does not exist, before the password is asked for: a 401 on every
// path would tell whoever probes the server what it is, whatever path it is given.
type TunnelPathMatcher interface {
	MatchTunnelPath(requestURL *url.URL) bool
}

func tunnelServesPath(handler TunnelHandler, request *http.Request) bool {
	matcher, isMatcher := handler.(TunnelPathMatcher)
	return !isMatcher || matcher.MatchTunnelPath(request.URL)
}
