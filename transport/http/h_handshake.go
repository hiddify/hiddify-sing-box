package http

import (
	"context"

	C "github.com/sagernet/sing-box/constant"
)

// hHandshakeTimeout bounds the wait for a proxy's answer to CONNECT, a variable for the tests.
var hHandshakeTimeout = C.TCPTimeout

// hHandshakeContext bounds the exchange with the proxy once the connection to it is there. Dials have
// no deadline and the connect timeout ends when the proxy accepts, so one that accepted and stayed
// silent held the dial for ever, and every retry of an app left a goroutine and a socket behind.
func hHandshakeContext(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(ctx, hHandshakeTimeout)
}
