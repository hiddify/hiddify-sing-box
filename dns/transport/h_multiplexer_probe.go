package transport

import (
	"context"

	mDNS "github.com/miekg/dns"
)

// exchangeSingleThenProbe asks on a connection of its own and, once it is answered and no other such
// connection is open, probes whether the server takes several queries on one connection. The probe
// used to be dialed beside the query: through a proxy, one more handshake with the proxy's server at
// the same moment, and some networks block a client that opens a few in parallel (hiddify-app #3041).
func (m *queryMultiplexer) exchangeSingleThenProbe(ctx context.Context, message *mDNS.Msg, callback func(response *mDNS.Msg, err error)) {
	answered := false
	m.singles.Add(1)
	m.exchangeSingle(ctx, message, func(response *mDNS.Msg, err error) {
		answered = err == nil
		callback(response, err)
	})
	if m.singles.Add(-1) == 0 && answered {
		m.maybeStartProbe(ctx, message)
	}
}
