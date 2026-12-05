package route

import (
	"context"

	"github.com/sagernet/sing-box/adapter"
)

// hLogResolveFailed reports a resolve action whose lookup failed. Upstream fails the connection
// (or rejects it at pre-match); Hiddify lets it go on by its domain, as if the rule were absent:
// the resolve action is there so IP rules can also match a domain, and a proxy can often still
// reach a domain the local DNS cannot resolve. hiddify-core adds the rule by default ("Resolve
// destination"), so a failure must not cost the connection, but it is still logged.
func (r *Router) hLogResolveFailed(ctx context.Context, metadata *adapter.InboundContext, err error) {
	r.logger.WarnContext(ctx, "resolve destination ", metadata.Destination, ": ", err, "; routing it by its domain")
}
