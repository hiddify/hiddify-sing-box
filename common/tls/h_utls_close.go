//go:build with_utls

package tls

// A browser closes the TCP connection without a close_notify alert; so do Xray's uTLS and REALITY
// clients (881d5abd). Only a half close (CloseWrite) still sends one: the peer has to see it.

func (c *utlsConnWrapper) Close() error {
	return c.NetConn().Close()
}

func (c *realityClientConnWrapper) Close() error {
	return c.NetConn().Close()
}
