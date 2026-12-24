package v2raygrpclite

import (
	"github.com/sagernet/sing-box/transport/http2client"
)

// hClientConn also tells the server when the app has sent all it has, as grpc-go's client does. A GunConn
// alone hid that: the server never learned of it, and one that answers only then never answered.
type hClientConn struct {
	*GunConn
	stream *http2client.StreamConn
}

func (c *hClientConn) CloseWrite() error {
	return c.stream.CloseWrite()
}
