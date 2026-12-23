package v2raygrpc

import (
	"context"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/h2window"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

type hSource struct {
	UnimplementedGunServiceServer
	message int
	total   int64 // of each stream
	sent    atomic.Int64
}

func (s *hSource) Tun(server GunService_TunServer) error {
	data := make([]byte, s.message)
	for n := int64(0); n < s.total; n += int64(s.message) {
		if err := server.Send(&Hunk{Data: data}); err != nil {
			return err
		}
		s.sent.Add(int64(s.message))
	}
	return nil
}

func hOpen(t *testing.T, source *hSource) func() net.Conn {
	h2window.Enabled = true
	t.Cleanup(func() { h2window.Enabled = false })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	server := grpc.NewServer()
	RegisterGunServiceServer(server, source)
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	client, err := NewClient(context.Background(), N.SystemDialer, M.SocksaddrFromNet(listener.Addr()),
		option.V2RayGRPCOptions{ServiceName: "transport.v2raygrpc.GunService"}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	return func() net.Conn {
		conn, err := client.DialContext(context.Background())
		require.NoError(t, err)
		return conn
	}
}

// Whatever the size of the messages, the smallest window never stops a stream for good, also
// with no window allowed to grow.
func TestH_GRPCStreamsDoNotStop(t *testing.T) {
	h2window.SetMemoryPressure(h2window.PressureCritical)
	defer h2window.SetMemoryPressure(h2window.PressureNone)
	for _, message := range []int{100, 8 << 10, 72 << 10, hMaxMessage - 16} {
		const total = 24 << 20
		conn := hOpen(t, &hSource{message: message, total: total})()
		done := make(chan int64, 1)
		go func() {
			n, _ := io.Copy(io.Discard, conn)
			done <- n
		}()
		select {
		case n := <-done:
			require.GreaterOrEqual(t, n, int64(total), message)
		case <-time.After(30 * time.Second):
			t.Fatal("stopped with messages of ", message)
		}
		conn.Close()
	}
}

// What nobody reads stays with the server, but for the smallest window.
func TestH_GRPCUnreadStreamsHoldLittle(t *testing.T) {
	source := &hSource{message: 8 << 10, total: 64 << 20}
	dial := hOpen(t, source)
	const streams = 10
	for range streams {
		defer dial().Close()
	}
	time.Sleep(2 * time.Second)
	// 256 KB each; the server's own 64 KB write quota for each stream counts as sent too
	require.LessOrEqual(t, source.sent.Load(), int64(streams*(256+128)<<10))
	require.Greater(t, source.sent.Load(), int64(streams*128<<10))
}
