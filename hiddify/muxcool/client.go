// Package muxcool is a client of Mux.Cool, Xray's multiplexing: many TCP and UDP connections inside
// one VLESS connection. Xray's XDRIVE server accepts nothing else (from 26.12.22), and there a
// session costs files in the storage, so one session for many connections is what it is made for.
//
// The frames are those of replace/sing-vmess/mux.go, the server side. There is no flow control in
// the protocol: a connection that nobody reads would hold back all the others on its carrier. So
// each connection has a bounded queue, and one that stays full for stallTimeout is ended.
package muxcool

import (
	"context"
	"net"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

const (
	// as Xray's client: at least 128 connections in one XDRIVE session, and never an id twice
	maxStreams = 128
	maxIDs     = 65535
	// Xray refuses packets above its buffer size and drops the whole carrier
	maxPayload = 8192
)

var (
	idleTimeout  = 16 * time.Second // as Xray's client
	stallTimeout = 10 * time.Second
	// A server answers a new TCP connection with data or its end, also when the destination does
	// not answer: it gives up on that after 5 s. The rest is for a storage that takes seconds each
	// way. Were it only UDP that nobody answers, one more carrier is dialed, and the old one ends
	// once it is idle.
	answerTimeout = 15 * time.Second
	// queueLimit is what one connection may hold for a slow reader: Xray's 512 KB, less where the
	// whole core has 50 MB.
	queueLimit = func() int {
		if runtime.GOOS == "ios" {
			return 128 << 10
		}
		return 512 << 10
	}()
)

// Client opens connections over shared carriers.
type Client struct {
	dial    func(ctx context.Context) (net.Conn, error)
	opening chan struct{} // held while a carrier is dialed: the others wait for it, not dial too

	access   sync.Mutex
	carriers []*carrier
	closed   bool
}

// NewClient returns a client whose carriers come from dial: VLESS connections with the Mux command.
func NewClient(dial func(ctx context.Context) (net.Conn, error)) *Client {
	return &Client{dial: dial, opening: make(chan struct{}, 1)}
}

// DialContext opens a TCP connection to destination. As with VLESS itself, the request goes with
// the first write.
func (c *Client) DialContext(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	s, err := c.open(ctx, destination, false)
	if err != nil {
		return nil, err
	}
	return &streamConn{s}, nil
}

// ListenPacket opens a UDP association, a *PacketConn; each packet has its own address.
func (c *Client) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	s, err := c.open(ctx, destination, true)
	if err != nil {
		return nil, err
	}
	return &PacketConn{s}, nil
}

func (c *Client) open(ctx context.Context, destination M.Socksaddr, packet bool) (*stream, error) {
	if s, err := c.openExisting(destination, packet); s != nil || err != nil {
		return s, err
	}
	select {
	case c.opening <- struct{}{}:
		defer func() { <-c.opening }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if s, err := c.openExisting(destination, packet); s != nil || err != nil {
		return s, err
	}
	conn, err := c.dialCarrier(ctx)
	if err != nil {
		return nil, err
	}
	next := newCarrier(conn)
	s := next.open(destination, packet)
	c.access.Lock()
	if c.closed {
		c.access.Unlock()
		next.close(net.ErrClosed)
		return nil, net.ErrClosed
	}
	c.carriers = append(c.carriers, next)
	c.access.Unlock()
	next.start(func() {
		c.access.Lock()
		c.carriers = slices.DeleteFunc(c.carriers, func(it *carrier) bool { return it == next })
		c.access.Unlock()
	})
	return s, nil
}

func (c *Client) openExisting(destination M.Socksaddr, packet bool) (*stream, error) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return nil, net.ErrClosed
	}
	for _, it := range c.carriers {
		if s := it.open(destination, packet); s != nil {
			return s, nil
		}
	}
	return nil, nil
}

// dialCarrier dials with the caller's deadline, but the carrier outlives the connection that asked
// for it, so its context does not end with the caller's.
func (c *Client) dialCarrier(ctx context.Context) (net.Conn, error) {
	dialCtx, cancel := context.WithCancel(context.WithoutCancel(adapter.ContextForMultiplexSession(ctx)))
	stop := context.AfterFunc(ctx, cancel)
	conn, err := c.dial(dialCtx)
	if !stop() && err == nil {
		conn.Close()
		err = ctx.Err()
	}
	if err != nil {
		cancel()
		return nil, err
	}
	return &cancelConn{conn, cancel}, nil
}

type cancelConn struct {
	net.Conn
	cancel context.CancelFunc
}

func (c *cancelConn) Close() error {
	defer c.cancel()
	return c.Conn.Close()
}

// Reset ends every carrier; the next connection dials a new one.
func (c *Client) Reset() {
	for _, it := range c.current() {
		it.close(E.New("multiplex connection reset"))
	}
}

// CloseIdleConnections ends the carriers that carry nothing.
func (c *Client) CloseIdleConnections() {
	for _, it := range c.current() {
		it.closeIdle()
	}
}

func (c *Client) current() []*carrier {
	c.access.Lock()
	defer c.access.Unlock()
	return slices.Clone(c.carriers)
}

func (c *Client) Close() error {
	c.access.Lock()
	c.closed = true
	c.access.Unlock()
	c.Reset()
	return nil
}
