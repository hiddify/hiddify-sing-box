package finalmask

import (
	"net"

	N "github.com/sagernet/sing/common/network"

	xfinalmask "github.com/xtls/xray-core/transport/internet/finalmask"
)

// tcpMaskConn is a TCP connection under the tcp masks. Xray's mask conns embed net.Conn, so they
// hide two things the router finds on the destination by type assertion:
//
//   - half-close: without CloseWrite the router closes the whole connection when the client
//     half-closes, and the rest of the server's answer is lost;
//   - the early write that opens a TCP Fast Open connection: without it a server-first protocol
//     (SSH, SMTP) waits forever, since nothing is ever written.
//
// Both go to the connection under the masks that pass data through after their handshake (Xray's
// Splice; the same layers Xray itself bypasses to splice), so nothing a mask still has to write is
// skipped. Under a mask that does not pass through, CloseWrite is that mask's own if it has one,
// otherwise the connection is closed as the router would.
type tcpMaskConn struct {
	net.Conn
}

func newTCPMaskConn(conn net.Conn) net.Conn {
	if conn == nil {
		return nil
	}
	return &tcpMaskConn{Conn: conn}
}

// under is the connection below the masks that pass data through.
func (c *tcpMaskConn) under() net.Conn {
	return xfinalmask.UnwrapTcpMask(c.Conn)
}

func (c *tcpMaskConn) CloseWrite() error {
	if closer, isCloser := N.UnwrapWriter(c.under()).(N.WriteCloser); isCloser {
		return closer.CloseWrite()
	}
	return c.Conn.Close()
}

func (c *tcpMaskConn) NeedHandshakeForWrite() bool {
	return N.NeedHandshakeForWriteAny(c.under())
}

// Write sends the router's empty write, which opens a TCP Fast Open connection with nothing to send
// yet, to the socket directly: a fragment mask cuts only the first write it gets, which must stay the
// ClientHello.
func (c *tcpMaskConn) Write(b []byte) (int, error) {
	if len(b) == 0 && c.NeedHandshakeForWrite() {
		return c.under().Write(b)
	}
	return c.Conn.Write(b)
}
