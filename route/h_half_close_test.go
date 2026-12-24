package route

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hTCPOutbound opens TCP connections, which can end one side at a time; peer gets the far end.
type hTCPOutbound struct {
	hDialOutbound
	t    *testing.T
	peer chan net.Conn
}

func (o *hTCPOutbound) DialContext(context.Context, string, M.Socksaddr) (net.Conn, error) {
	local, remote := hPair(o.t)
	o.peer <- remote
	return local, nil
}

type hHalfCloseConn struct {
	app      *net.TCPConn
	peer     *net.TCPConn
	closed   chan struct{}
	closings atomic.Int32
}

func hSetHalfCloseTimeout(t *testing.T, timeout time.Duration) {
	previous := hHalfCloseIdleTimeout
	hHalfCloseIdleTimeout = timeout
	t.Cleanup(func() { hHalfCloseIdleTimeout = previous })
}

// hHalfCloseOpen opens a connection through the manager and lets a request and an answer pass.
func hHalfCloseOpen(t *testing.T, destination string, fallback bool) *hHalfCloseConn {
	ctx, manager, _ := hDialManager(t)
	manager.hIPv6Fallback = fallback
	outbound := &hTCPOutbound{t: t, peer: make(chan net.Conn, 1)}
	app, core := hPair(t)
	c := &hHalfCloseConn{app: app.(*net.TCPConn), closed: make(chan struct{})}
	metadata := adapter.InboundContext{Network: N.NetworkTCP, Destination: M.ParseSocksaddr(destination)}
	if fallback {
		metadata.Domain = "site.example"
	}
	go manager.NewConnection(ctx, outbound, core, metadata, func(error) {
		if c.closings.Add(1) == 1 {
			close(c.closed)
		}
	})
	c.peer = (<-outbound.peer).(*net.TCPConn)
	for _, conn := range []net.Conn{c.app, c.peer} {
		conn.SetDeadline(time.Now().Add(20 * time.Second))
	}
	hPass(t, c.app, c.peer)
	hPass(t, c.peer, c.app)
	return c
}

func hPass(t *testing.T, from net.Conn, to net.Conn) {
	t.Helper()
	_, err := from.Write([]byte("hello"))
	require.NoError(t, err)
	_, err = io.ReadFull(to, make([]byte, 5))
	require.NoError(t, err)
}

func (c *hHalfCloseConn) isClosed(within time.Duration) bool {
	select {
	case <-c.closed:
		return true
	case <-time.After(within):
		return false
	}
}

// One side ended and the other neither sends nor ends: the connection is closed after the limit,
// whichever side it was, on every way a connection takes through the manager.
func TestH_HalfClosedConnectionIsClosedWhenIdle(t *testing.T) {
	hSetHalfCloseTimeout(t, 300*time.Millisecond)
	for name, open := range map[string]func(*testing.T) *hHalfCloseConn{
		"domain":        func(t *testing.T) *hHalfCloseConn { return hHalfCloseOpen(t, "site.example:443", false) },
		"IPv6 fallback": func(t *testing.T) *hHalfCloseConn { return hHalfCloseOpen(t, "[2001:db8::1]:443", true) },
	} {
		for _, appFirst := range []bool{true, false} {
			t.Run(name, func(t *testing.T) {
				c := open(t)
				first, second := c.app, c.peer
				if !appFirst {
					first, second = c.peer, c.app
				}
				started := time.Now()
				require.NoError(t, first.CloseWrite())
				_, err := second.Read(make([]byte, 1))
				require.ErrorIs(t, err, io.EOF, "the end reaches the other side at once")
				require.True(t, c.isClosed(5*time.Second), "still open")
				require.GreaterOrEqual(t, time.Since(started), 290*time.Millisecond)
				_, err = first.Read(make([]byte, 1))
				require.Error(t, err)
				require.EqualValues(t, 1, c.closings.Load())
			})
		}
	}
}

// An answer that did not end is never handed to the app as a whole one: it gets a reset, not an end.
func TestH_HalfCloseLimitResetsTheApp(t *testing.T) {
	hSetHalfCloseTimeout(t, 300*time.Millisecond)
	c := hHalfCloseOpen(t, "site.example:443", false)
	require.NoError(t, c.app.CloseWrite())
	go func() { // more than the app reads
		_, _ = c.peer.Write(make([]byte, 32<<20))
	}()
	require.True(t, c.isClosed(10*time.Second))
	_, err := io.Copy(io.Discard, c.app)
	require.Error(t, err, "a cut answer looked complete")
}

// Bytes in the direction that goes on keep the connection, however long it takes.
func TestH_HalfClosedConnectionThatTransfersStays(t *testing.T) {
	const timeout = 400 * time.Millisecond
	hSetHalfCloseTimeout(t, timeout)
	for _, appFirst := range []bool{true, false} {
		c := hHalfCloseOpen(t, "site.example:443", false)
		first, second := c.app, c.peer
		if !appFirst {
			first, second = c.peer, c.app
		}
		require.NoError(t, first.CloseWrite())
		for range 12 {
			time.Sleep(timeout / 4)
			hPass(t, second, first)
		}
		require.False(t, c.isClosed(0))
		require.True(t, c.isClosed(5*time.Second), "idle again, it is closed after the limit")
	}
}

// Without a half-close there is no limit, and one that ends both ways leaves no timer behind.
func TestH_HalfCloseLimitOnlyAfterAHalfClose(t *testing.T) {
	hSetHalfCloseTimeout(t, 200*time.Millisecond)
	c := hHalfCloseOpen(t, "site.example:443", false)
	require.False(t, c.isClosed(700*time.Millisecond), "idle but whole")
	hPass(t, c.app, c.peer)
	require.NoError(t, c.app.CloseWrite())
	require.NoError(t, c.peer.CloseWrite())
	require.True(t, c.isClosed(100*time.Millisecond))

	_, manager, _ := hDialManager(t)
	local, remote := net.Pipe()
	relay := manager.hNewRelay(local, remote, nil)
	relay.Finish(false, io.ErrClosedPipe)
	relay.Finish(true, io.ErrClosedPipe)
	relay.arm(context.Background(), false)
	require.Nil(t, relay.timer, "armed after its end")
}
