package ssh

import "net"

// hWriteErrorConn closes the connection when a write fails. The SSH library only remembers the
// error: the session then fails every channel, but its Wait goes on until a read fails too, so the
// outbound kept the dead session and never connected again.
type hWriteErrorConn struct {
	net.Conn
}

func (c hWriteErrorConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.Conn.Close()
	}
	return n, err
}
