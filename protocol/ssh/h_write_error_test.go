package ssh

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hWriteFailsDialer gives connections whose writes fail while fail is set; reads go on waiting.
type hWriteFailsDialer struct {
	N.Dialer
	fail atomic.Bool
}

type hWriteFailsConn struct {
	net.Conn
	fail *atomic.Bool
}

func (c *hWriteFailsConn) Write(p []byte) (int, error) {
	if c.fail.Load() {
		return 0, errors.New("write failed")
	}
	return c.Conn.Write(p)
}

func (d *hWriteFailsDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	return &hWriteFailsConn{Conn: conn, fail: &d.fail}, nil
}

func TestH_SSHOutboundReconnectsAfterWriteError(t *testing.T) {
	t.Parallel()
	f := startInbound(t, nil)
	out := newTestOutbound(t, f, nil)
	dialer := &hWriteFailsDialer{Dialer: out.dialer}
	out.dialer = dialer
	destination := M.ParseSocksaddr("198.51.100.7:9000")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := out.DialContext(ctx, N.NetworkTCP, destination)
	require.NoError(t, err)
	defer conn.Close()

	dialer.fail.Store(true)
	conn.Write([]byte("lost"))
	time.Sleep(100 * time.Millisecond)
	dialer.fail.Store(false)
	require.Eventually(t, func() bool {
		dialCtx, cancelDial := context.WithTimeout(ctx, time.Second)
		defer cancelDial()
		again, err := out.DialContext(dialCtx, N.NetworkTCP, destination)
		if err != nil {
			return false
		}
		again.Close()
		return true
	}, 5*time.Second, 50*time.Millisecond, "the outbound keeps the dead session")
}
