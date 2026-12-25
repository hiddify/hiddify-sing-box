package v2raygrpc

import (
	"context"
	"net"
	"sync"

	internal_credentials "github.com/sagernet/sing-box/transport/v2raygrpc/credentials"
	mux "github.com/sagernet/sing-mux"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// A gRPC connection whose line was gone for a while, or that a NAT forgot, took each new stream and never
// answered: requests hung for a minute and more without an error, so nothing else was tried, and went on failing
// when the line was back. `idle_timeout` pings such a connection, but it is off by default, as grpc-go's servers
// end the connection of a client that pings more than once in five minutes. So the client only watches: see
// mux.HSilence. New streams get a new connection, and the silent one closes with its last stream.

// hConn is a connection to the server.
type hConn struct {
	*grpc.ClientConn
	silence *mux.HSilence
}

// hRetire takes conn away from new streams. The caller holds connAccess.
func (c *Client) hRetire(conn *hConn) {
	c.roundAccess.Lock()
	defer c.roundAccess.Unlock()
	if !c.conn.CompareAndSwap(conn, nil) {
		return // the client closed it
	}
	if c.hRetired == nil {
		c.hRetired = make(map[*hConn]struct{})
	}
	c.hRetired[conn] = struct{}{}
	c.hDropLocked(conn)
}

// hDropLocked closes a retired connection without streams.
func (c *Client) hDropLocked(conn *hConn) {
	if _, retired := c.hRetired[conn]; retired && conn.silence.Idle() {
		delete(c.hRetired, conn)
		go conn.Close()
	}
}

// hWatch is a stream's part.
type hWatch struct {
	*mux.HSilenceStream
	close func()
}

func (c *Client) hWatchStream(conn *hConn) *hWatch {
	stream := conn.silence.Open()
	return &hWatch{stream, sync.OnceFunc(func() {
		stream.Close()
		c.roundAccess.Lock()
		defer c.roundAccess.Unlock()
		c.hDropLocked(conn)
	})}
}

func (w *hWatch) asked() {
	if w != nil {
		w.Asked()
	}
}

func (w *hWatch) closed() {
	if w != nil {
		w.close()
	}
}

// hWatchCredentials sees what comes over the connection.
type hWatchCredentials struct {
	credentials.TransportCredentials
	silence *mux.HSilence
}

func (c hWatchCredentials) ClientHandshake(ctx context.Context, authority string, rawConn net.Conn) (net.Conn, credentials.AuthInfo, error) {
	conn, info, err := c.TransportCredentials.ClientHandshake(ctx, authority, rawConn)
	if err != nil {
		return nil, nil, err
	}
	c.silence.Heard()
	// grpc-go sets the keepalive's TCP timeout through the socket
	return internal_credentials.WrapSyscallConn(conn, &hWatchedConn{conn, c.silence}), info, nil
}

func (c hWatchCredentials) Clone() credentials.TransportCredentials {
	return hWatchCredentials{c.TransportCredentials.Clone(), c.silence}
}

type hWatchedConn struct {
	net.Conn
	silence *mux.HSilence
}

func (c *hWatchedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.silence.Heard()
	}
	return n, err
}
