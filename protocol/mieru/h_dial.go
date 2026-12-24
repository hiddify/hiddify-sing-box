package mieru

import (
	"context"
	"net"
)

// hDial dials through the mieru client. When the server refuses the destination the client returns
// the error together with a connection that is still open (enfein/mieru@14161ed, after v3.41.0):
// nothing closed it, so every refused connection left a session on the multiplexer.
func (o *Outbound) hDial(ctx context.Context, destination net.Addr) (net.Conn, error) {
	conn, err := o.client.DialContext(ctx, destination)
	if err != nil {
		if conn != nil {
			conn.Close()
		}
		return nil, err
	}
	return conn, nil
}
