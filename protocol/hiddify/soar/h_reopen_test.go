package soar

import (
	"context"
	"encoding/base64"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/route"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

// The tunnel works again after sing-box closed its sockets, which it does when the network
// changes and when all connections are closed: the client stopped reading for good, and every
// connection failed until the next connect.
func TestH_SoarSurvivesCloseAll(t *testing.T) {
	t.Parallel()
	for name, pool := range map[string]bool{"smart pool": true, "resolvers as paths": false} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			pub, priv := testKey(t)
			relay := startRelay(t, startSoarServer(t, priv, startEcho(t)))
			logger := log.NewNOPFactory().Logger()
			ctx := service.ContextWithDefaultRegistry(context.Background())
			manager := route.NewConnectionManager(ctx, logger)
			service.MustRegister[adapter.ConnectionManager](ctx, manager)
			created, err := NewOutbound(ctx, nil, logger, "soar-out", option.SoarOptions{
				Domain:        testZone,
				PublicKey:     base64.StdEncoding.EncodeToString(pub),
				Resolvers:     []string{relay},
				SmartPool:     &option.SmartPoolOptions{Enabled: pool},
				PreTestDomain: "found.test",
			})
			require.NoError(t, err)
			out := created.(*Outbound)
			t.Cleanup(func() { out.Close() })
			require.NoError(t, out.PreStart())
			require.NoError(t, out.PostStart())
			echoThrough(t, out)
			for range 3 {
				manager.CloseAll()
				echoThrough(t, out)
			}
			require.NoError(t, out.Close())
		})
	}
}

// deadSocket fails every read at once, as a socket on an interface that is gone.
type deadSocket struct{ net.PacketConn }

func (deadSocket) ReadFrom([]byte) (int, net.Addr, error) { return 0, nil, errors.New("dead") }

// A socket that keeps failing is not opened in a loop: only a write opens it, and after a failure
// not before a growing wait. An idle tunnel opens nothing. Close ends it for good.
func TestH_SoarSocketReopenBacksOff(t *testing.T) {
	t.Parallel()
	var opened atomic.Int32
	conn, err := newSplitPacketConn(context.Background(), nil, func(ctx context.Context) (net.PacketConn, error) {
		opened.Add(1)
		inner, err := net.ListenPacket("udp", "127.0.0.1:0")
		return deadSocket{inner}, err
	})
	require.NoError(t, err)
	time.Sleep(300 * time.Millisecond)
	require.Equal(t, int32(1), opened.Load(), "opened without a write")

	target := &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 9}
	for start := time.Now(); time.Since(start) < time.Second; time.Sleep(time.Millisecond) {
		_, _ = conn.WriteTo([]byte("x"), target)
	}
	// again at once, then after 0.2, 0.4 and 0.8 s
	require.GreaterOrEqual(t, opened.Load(), int32(3))
	require.LessOrEqual(t, opened.Load(), int32(6))

	require.NoError(t, conn.Close())
	before := opened.Load()
	_, err = conn.WriteTo([]byte("x"), target)
	require.ErrorIs(t, err, net.ErrClosed)
	_, _, err = conn.ReadFrom(make([]byte, 10))
	require.ErrorIs(t, err, net.ErrClosed)
	require.Equal(t, before, opened.Load())
}
