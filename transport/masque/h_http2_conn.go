package masque

import (
	"io"
	"net"
	"net/http"
	"sync"
)

// http2Conns are the TCP connections an HTTP/2 client of one tunnel dialed.
//
// Closing a stream of golang.org/x/net/http2 takes the locks of its connection, and a write that
// is stuck (the network went away, the socket's buffer is full) holds them until TCP gives up.
// So the end of the tunnel closes the TCP connection first, which ends the stuck write. The
// client serves one tunnel, and its connection would stay open, idle, for good otherwise.
type http2Conns struct {
	access sync.Mutex
	closed bool
	conns  []net.Conn
}

// add keeps conn to be closed with the tunnel; it is closed at once when the tunnel is already.
func (c *http2Conns) add(conn net.Conn) error {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		_ = conn.Close()
		return net.ErrClosed
	}
	c.conns = append(c.conns, conn)
	return nil
}

func (c *http2Conns) close() {
	c.access.Lock()
	conns := c.conns
	c.conns, c.closed = nil, true
	c.access.Unlock()
	for _, conn := range conns {
		_ = conn.Close()
	}
}

// http2Transport makes the one request of a tunnel. The body of its answer owns the TCP
// connection, and a request that failed leaves none open.
type http2Transport struct {
	http.RoundTripper
	conns *http2Conns
}

func (t *http2Transport) RoundTrip(request *http.Request) (*http.Response, error) {
	response, err := t.RoundTripper.RoundTrip(request)
	if err != nil {
		t.conns.close()
		return nil, err
	}
	response.Body = &http2Body{ReadCloser: response.Body, conns: t.conns}
	return response, nil
}

type http2Body struct {
	io.ReadCloser
	conns *http2Conns
}

func (b *http2Body) Close() error {
	b.conns.close()
	return b.ReadCloser.Close()
}
