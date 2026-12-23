package muxcool

import (
	"bytes"
	"context"
	"crypto/rand"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	vmess "github.com/sagernet/sing-vmess"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

var (
	hEcho  = M.ParseSocksaddrHostPort("echo.example.com", 80)
	hFlood = M.ParseSocksaddrHostPort("flood.example.com", 80)
	hOnce  = M.ParseSocksaddrHostPort("once.example.com", 80)
)

// hHandler is the far side: it echoes, floods, or answers once and closes.
type hHandler struct{ opened, floodsEnded atomic.Int32 }

func (h *hHandler) NewConnectionEx(_ context.Context, conn net.Conn, _ M.Socksaddr, destination M.Socksaddr, _ N.CloseHandlerFunc) {
	h.opened.Add(1)
	defer conn.Close()
	switch destination {
	case hEcho:
		_, _ = io.CopyBuffer(struct{ io.Writer }{conn}, struct{ io.Reader }{conn}, make([]byte, 8000))
	case hFlood:
		go io.Copy(io.Discard, conn)
		data := make([]byte, 8000)
		for {
			if _, err := conn.Write(data); err != nil {
				h.floodsEnded.Add(1)
				return
			}
		}
	case hOnce:
		_, _ = conn.Write([]byte("bye"))
	}
}

func (h *hHandler) NewPacketConnectionEx(_ context.Context, conn N.PacketConn, _ M.Socksaddr, _ M.Socksaddr, _ N.CloseHandlerFunc) {
	h.opened.Add(1)
	defer conn.Close()
	for {
		buffer := buf.NewSize(20000)
		buffer.Resize(1000, 0)
		destination, err := conn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			return
		}
		// answered from the address it went to
		if err = conn.WritePacket(buffer, destination); err != nil {
			return
		}
	}
}

func hClient(t *testing.T) (*Client, *hHandler, *atomic.Int32) {
	t.Helper()
	handler, dials := &hHandler{}, &atomic.Int32{}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				_ = vmess.HandleMuxConnection(context.Background(), conn, M.Socksaddr{}, handler)
				conn.Close()
			}()
		}
	}()
	client := NewClient(func(ctx context.Context) (net.Conn, error) {
		dials.Add(1)
		return new(net.Dialer).DialContext(ctx, "tcp", listener.Addr().String())
	})
	t.Cleanup(func() { client.Close() })
	return client, handler, dials
}

func hSet[T any](t *testing.T, target *T, value T) {
	old := *target
	*target = value
	t.Cleanup(func() { *target = old })
}

func hRoundTrip(conn net.Conn, size int) error {
	data := make([]byte, size)
	_, _ = rand.Read(data)
	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(data)
		writeErr <- err
	}()
	got := make([]byte, size)
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	if _, err := io.ReadFull(conn, got); err != nil {
		return err
	}
	if !bytes.Equal(data, got) {
		return io.ErrUnexpectedEOF
	}
	return <-writeErr
}

func TestH_MuxManyConnectionsOneCarrier(t *testing.T) {
	client, _, dials := hClient(t)
	var group sync.WaitGroup
	errs := make(chan error, 100)
	for range 100 {
		group.Go(func() {
			conn, err := client.DialContext(t.Context(), hEcho)
			if err == nil {
				defer conn.Close()
				err = hRoundTrip(conn, 100000)
			}
			errs <- err
		})
	}
	group.Wait()
	for range 100 {
		require.NoError(t, <-errs)
	}
	require.EqualValues(t, 1, dials.Load())
}

func TestH_MuxSecondCarrierWhenFull(t *testing.T) {
	client, _, dials := hClient(t)
	for range maxStreams + 1 {
		conn, err := client.DialContext(t.Context(), hEcho)
		require.NoError(t, err)
		defer conn.Close()
	}
	require.EqualValues(t, 2, dials.Load())
}

func TestH_MuxPackets(t *testing.T) {
	client, handler, _ := hClient(t)
	first, second := M.ParseSocksaddrHostPort("1.2.3.4", 53), M.ParseSocksaddrHostPort("2001:db8::1", 5353)
	conn, err := client.ListenPacket(t.Context(), first)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	for _, destination := range []M.Socksaddr{first, second, first} {
		_, err = conn.WriteTo([]byte(destination.String()), destination.UDPAddr())
		require.NoError(t, err)
		p := make([]byte, 1500)
		n, from, err := conn.ReadFrom(p)
		require.NoError(t, err)
		require.Equal(t, destination.String(), string(p[:n]))
		require.Equal(t, destination, M.SocksaddrFromNet(from))
	}
	require.EqualValues(t, 1, handler.opened.Load())
	_, err = conn.WriteTo(make([]byte, maxPayload+1), first.UDPAddr())
	require.Error(t, err, "Xray drops the whole carrier on such a packet")
	_, err = conn.WriteTo(make([]byte, maxPayload), first.UDPAddr())
	require.NoError(t, err, "and it is not sent")
}

// What the server sent before its end is read, then EOF; the carrier stays.
func TestH_MuxServerEnds(t *testing.T) {
	client, _, dials := hClient(t)
	for range 3 {
		conn, err := client.DialContext(t.Context(), hOnce)
		require.NoError(t, err)
		_, err = conn.Write(nil) // the server speaks first
		require.NoError(t, err)
		content, err := io.ReadAll(conn)
		require.NoError(t, err)
		require.Equal(t, "bye", string(content))
		_, err = conn.Write([]byte("late"))
		require.ErrorIs(t, err, io.ErrClosedPipe)
		conn.Close()
	}
	require.EqualValues(t, 1, dials.Load())
}

// A connection nobody reads must not hold back the others for good.
func TestH_MuxStalledConnectionIsEnded(t *testing.T) {
	hSet(t, &stallTimeout, 200*time.Millisecond)
	hSet(t, &queueLimit, 64<<10)
	client, handler, _ := hClient(t)
	stalled, err := client.DialContext(t.Context(), hFlood)
	require.NoError(t, err)
	defer stalled.Close()
	_, err = stalled.Write([]byte("go"))
	require.NoError(t, err)
	time.Sleep(50 * time.Millisecond)
	other, err := client.DialContext(t.Context(), hEcho)
	require.NoError(t, err)
	defer other.Close()
	require.NoError(t, hRoundTrip(other, 100000))
	n, err := io.Copy(io.Discard, stalled)
	require.ErrorContains(t, err, "nothing read")
	require.LessOrEqual(t, n, int64(64<<10+8000), "the queue is bounded")
	require.Eventually(t, func() bool { return handler.floodsEnded.Load() == 1 }, 5*time.Second, 5*time.Millisecond,
		"the server stops sending to an ended connection")
}

func TestH_MuxDeadlineAndClose(t *testing.T) {
	client, handler, _ := hClient(t)
	conn, err := client.DialContext(t.Context(), hEcho)
	require.NoError(t, err)
	require.True(t, N.NeedHandshakeForWrite(conn))
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(20*time.Millisecond)))
	_, err = conn.Read(make([]byte, 1))
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	require.NoError(t, hRoundTrip(conn, 10))
	require.False(t, N.NeedHandshakeForWrite(conn))
	_ = conn.SetReadDeadline(time.Time{})
	readErr := make(chan error, 1)
	go func() {
		_, err := conn.Read(make([]byte, 1))
		readErr <- err
	}()
	time.Sleep(20 * time.Millisecond)
	conn.Close()
	require.ErrorIs(t, <-readErr, net.ErrClosed)
	// one that was never written to is unknown to the server
	unused, err := client.DialContext(t.Context(), hEcho)
	require.NoError(t, err)
	unused.Close()
	require.EqualValues(t, 1, handler.opened.Load())
}

func TestH_MuxIdleAndReset(t *testing.T) {
	hSet(t, &idleTimeout, 50*time.Millisecond)
	client, _, dials := hClient(t)
	conn, err := client.DialContext(t.Context(), hEcho)
	require.NoError(t, err)
	time.Sleep(150 * time.Millisecond)
	require.NoError(t, hRoundTrip(conn, 10), "a carrier in use is not idle")
	conn.Close()
	require.Eventually(t, func() bool { return len(client.current()) == 0 }, 5*time.Second, 5*time.Millisecond)

	conn, err = client.DialContext(t.Context(), hEcho)
	require.NoError(t, err)
	require.EqualValues(t, 2, dials.Load())
	client.CloseIdleConnections()
	require.NoError(t, hRoundTrip(conn, 10))
	client.Reset()
	_, err = conn.Read(make([]byte, 1))
	require.ErrorContains(t, err, "reset")
	conn, err = client.DialContext(t.Context(), hEcho)
	require.NoError(t, err)
	require.NoError(t, hRoundTrip(conn, 10))
	client.Close()
	_, err = client.DialContext(t.Context(), hEcho)
	require.ErrorIs(t, err, net.ErrClosed)
}

// The carrier serves the others after the one that dialed it is canceled.
func TestH_MuxCarrierOutlivesItsFirstContext(t *testing.T) {
	var dialContext context.Context
	client, _, _ := hClient(t)
	dial := client.dial
	client.dial = func(ctx context.Context) (net.Conn, error) {
		dialContext = ctx
		return dial(ctx)
	}
	ctx, cancel := context.WithCancel(t.Context())
	first, err := client.DialContext(ctx, hEcho)
	require.NoError(t, err)
	cancel()
	first.Close()
	require.NoError(t, dialContext.Err())
	second, err := client.DialContext(t.Context(), hEcho)
	require.NoError(t, err)
	require.NoError(t, hRoundTrip(second, 1000))
	client.Close()
	require.Error(t, dialContext.Err())
}

// After a restart of the server the storage still takes what is written, and nothing answers: new
// connections must get a carrier of their own, however many keep the old one busy.
func TestH_MuxSilentServer(t *testing.T) {
	hSet(t, &answerTimeout, 300*time.Millisecond)
	client, _, dials := hClient(t)
	dial := client.dial
	client.dial = func(ctx context.Context) (net.Conn, error) {
		if dials.Load() > 0 {
			return dial(ctx)
		}
		dials.Add(1)
		near, far := net.Pipe()
		t.Cleanup(func() { far.Close() })
		go io.Copy(io.Discard, far)
		return near, nil
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		require.True(t, time.Now().Before(deadline), "every connection still goes to the silent server")
		conn, err := client.DialContext(t.Context(), hEcho)
		require.NoError(t, err)
		defer conn.Close() // stays open: the old carrier never gets idle
		_, err = conn.Write([]byte("hello"))
		require.NoError(t, err)
		_ = conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
		if _, err = io.ReadFull(conn, make([]byte, 5)); err == nil {
			break
		}
	}
	require.EqualValues(t, 2, dials.Load())
}

// Quiet connections are no sign of a dead server.
func TestH_MuxQuietIsNotSilent(t *testing.T) {
	hSet(t, &answerTimeout, 100*time.Millisecond)
	client, _, dials := hClient(t)
	conn, err := client.DialContext(t.Context(), hEcho)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, hRoundTrip(conn, 100))
	time.Sleep(300 * time.Millisecond)
	second, err := client.DialContext(t.Context(), hEcho)
	require.NoError(t, err)
	defer second.Close()
	require.NoError(t, hRoundTrip(second, 100))
	require.EqualValues(t, 1, dials.Load())
}
