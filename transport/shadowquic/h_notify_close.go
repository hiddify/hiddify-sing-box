package shadowquic

import (
	"context"

	N "github.com/sagernet/sing/common/network"
)

var (
	_ N.CloseNotifier = (*clientConn)(nil)
	_ N.CloseNotifier = (*serverStreamConn)(nil)
)

// NotifyClose tells the relay when the peer gave the stream up. Without it the relay takes these
// streams for ones that cannot be half-closed, and ends the connection as soon as one side has
// sent everything, cutting off the answer still on its way.
func (c *clientConn) NotifyClose(callback func()) {
	context.AfterFunc(c.Stream.Context(), callback)
}

// NotifyClose is clientConn.NotifyClose, for the server's side.
func (c *serverStreamConn) NotifyClose(callback func()) {
	context.AfterFunc(c.Stream.Context(), callback)
}
