package v2raygrpc

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/option"
	mux "github.com/sagernet/sing-mux"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// hLine dials connections that can go silent, as when a NAT forgot them: what is sent is taken and lost.
type hLine struct {
	N.Dialer
	access sync.Mutex
	conns  []*hLineConn
}

type hLineConn struct {
	net.Conn
	dead   atomic.Bool
	closed atomic.Bool
}

func (c *hLineConn) Write(p []byte) (int, error) {
	if c.dead.Load() {
		return len(p), nil
	}
	return c.Conn.Write(p)
}

func (c *hLineConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

func (l *hLine) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	conn, err := N.SystemDialer.DialContext(ctx, network, destination)
	if err != nil {
		return nil, err
	}
	l.access.Lock()
	defer l.access.Unlock()
	line := &hLineConn{Conn: conn}
	l.conns = append(l.conns, line)
	return line, nil
}

func (l *hLine) all() []*hLineConn {
	l.access.Lock()
	defer l.access.Unlock()
	return append([]*hLineConn(nil), l.conns...)
}

// New streams leave a connection that went silent, which closes with its last stream, or with the client.
func TestH_GRPCNewStreamsLeaveASilentConnection(t *testing.T) {
	timeout := mux.HSilenceTimeout
	mux.HSilenceTimeout = 500 * time.Millisecond
	defer func() { mux.HSilenceTimeout = timeout }()
	for _, clientCloses := range []bool{false, true} {
		line := &hLine{}
		client, err := NewClient(context.Background(), line, echoServer(t), option.V2RayGRPCOptions{ServiceName: "tun"}, nil)
		require.NoError(t, err)
		defer client.Close()
		echoOnce(t, client)
		waits, err := client.DialContext(context.Background())
		require.NoError(t, err)
		_, err = waits.Write([]byte("ping"))
		require.NoError(t, err)
		_, err = io.ReadFull(waits, make([]byte, 4))
		require.NoError(t, err)
		time.Sleep(mux.HSilenceTimeout + 100*time.Millisecond)
		echoOnce(t, client)
		require.Len(t, line.all(), 1, "a connection that is only quiet is kept")

		time.Sleep(50 * time.Millisecond) // the server's last frames come first
		line.all()[0].dead.Store(true)
		_, err = waits.Write([]byte("lost"))
		require.NoError(t, err)
		time.Sleep(mux.HSilenceTimeout + 100*time.Millisecond)
		echoOnce(t, client)
		conns := line.all()
		require.Len(t, conns, 2)
		require.False(t, conns[0].closed.Load(), "its stream may still get an answer")
		if clientCloses {
			require.NoError(t, client.Close())
		} else {
			require.NoError(t, waits.Close())
		}
		require.Eventually(t, conns[0].closed.Load, 5*time.Second, 10*time.Millisecond, "nobody closes it")
	}
}
