package http

import (
	"context"
	"time"
)

// hHandshakeTimeout bounds the wait for a proxy's answer to CONNECT, a variable for the tests. The
// proxy gives it once it has reached the destination, which takes the HTTP port of Tor up to two
// minutes for an onion site.
var hHandshakeTimeout = 130 * time.Second

// hHandshakeContext bounds the exchange with the proxy once the connection to it is there. Dials have
// no deadline and the connect timeout ends when the proxy accepts, so one that accepted and stayed
// silent held the dial for ever, and every retry of an app left a goroutine and a socket behind.
func hHandshakeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, hHandshakeTimeout)
}
