package wholepacket

import (
	"context"
	"crypto/tls"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/stretchr/testify/require"
)

// hStreamPacketConn is a proxy's packet connection over a stream, as VLESS XUDP over WebSocket:
// it has no read deadline of its own, and a read waits until a packet comes or it is closed.
type hStreamPacketConn struct {
	closeOnce sync.Once
	closed    chan struct{}
}

func newHStreamPacketConn() *hStreamPacketConn {
	return &hStreamPacketConn{closed: make(chan struct{})}
}

func (c *hStreamPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	<-c.closed
	return 0, nil, net.ErrClosed
}

func (c *hStreamPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	return len(p), nil
}

func (c *hStreamPacketConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *hStreamPacketConn) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}
}

func (c *hStreamPacketConn) SetDeadline(time.Time) error      { return os.ErrInvalid }
func (c *hStreamPacketConn) SetReadDeadline(time.Time) error  { return os.ErrInvalid }
func (c *hStreamPacketConn) SetWriteDeadline(time.Time) error { return os.ErrInvalid }
func (c *hStreamPacketConn) NeedAdditionalReadDeadline() bool { return true }

func TestH_WrapReadDeadline(t *testing.T) {
	conn := newHStreamPacketConn()
	defer conn.Close()
	wrapped := Wrap(conn)
	require.NoError(t, wrapped.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	done := make(chan error, 1)
	go func() {
		_, _, err := wrapped.ReadFrom(make([]byte, 1500))
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(2 * time.Second):
		t.Fatal("the read deadline did not end the read")
	}
	require.Same(t, wrapped, Wrap(wrapped), "wrapped once")
}

// TestH_WrapQUICCloseReturns is the hang of hiddify-app#2951: a QUIC dial through a proxy was
// cancelled, and closing its transport waited forever for a read the read deadline could not end.
func TestH_WrapQUICCloseReturns(t *testing.T) {
	conn := newHStreamPacketConn()
	defer conn.Close()
	transport := &quic.Transport{Conn: Wrap(conn)}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := transport.Dial(ctx, &net.UDPAddr{IP: net.IPv4(162, 159, 198, 1), Port: 443},
		&tls.Config{ServerName: "example.com", NextProtos: []string{"h3"}}, &quic.Config{})
	require.Error(t, err)
	closed := make(chan error, 1)
	go func() { closed <- transport.Close() }()
	select {
	case <-closed:
	case <-time.After(2 * time.Second):
		t.Fatal("closing the QUIC transport hung on the proxy's read")
	}
}
