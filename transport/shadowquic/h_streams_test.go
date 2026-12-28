package shadowquic

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func hAddress(index int) M.Socksaddr {
	return M.SocksaddrFrom(netip.AddrFrom4([4]byte{10, 0, byte(index >> 8), byte(index)}), 53)
}

func hSend(conn N.NetPacketConn, payload string, destination M.Socksaddr) error {
	buffer := buf.NewPacket()
	buffer.Resize(8, 0)
	buffer.WriteString(payload)
	return conn.WritePacket(buffer, destination)
}

// More than 100 connections of one user are open at once: the 101st hung until another one closed.
func TestH_ManyConnections(t *testing.T) {
	client := hEchoServer(t, 30*time.Second, false)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	for range 150 {
		conn, err := client.DialConn(ctx, M.ParseSocksaddr("1.2.3.4:80"))
		require.NoError(t, err)
		defer conn.Close()
		hEcho(t, conn, "hello")
	}
}

// The same for the addresses of a UDP session over streams, in both directions.
func TestH_ManyUDPAddressesOverStreams(t *testing.T) {
	client, _ := hServer(t, hEchoHandler{}, 30*time.Second, false, true)
	netConn, err := client.ListenPacket(t.Context())
	require.NoError(t, err)
	defer netConn.Close()
	conn := netConn.(N.NetPacketConn)
	for i := range 150 {
		require.NoError(t, conn.SetDeadline(time.Now().Add(5*time.Second)))
		require.NoError(t, hSend(conn, "hello", hAddress(i)))
		buffer := buf.NewPacket()
		from, err := conn.ReadPacket(buffer)
		require.NoError(t, err, i)
		require.Equal(t, hAddress(i), from)
		buffer.Release()
	}
}

// Closing a UDP session while it sends to new addresses ended the app: Close walked the map of
// streams that the sender was writing to.
func TestH_CloseWhileSending(t *testing.T) {
	client, _ := hServer(t, hEchoHandler{}, 30*time.Second, false, true)
	for range 20 {
		netConn, err := client.ListenPacket(t.Context())
		require.NoError(t, err)
		conn := netConn.(N.NetPacketConn)
		sent, done := make(chan struct{}, 1), make(chan struct{})
		go func() {
			defer close(done)
			for i := 0; hSend(conn, "hello", hAddress(i)) == nil; i++ {
				select {
				case sent <- struct{}{}:
				default:
				}
			}
		}()
		<-sent
		conn.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatal("the sender goes on after Close")
		}
		require.Error(t, hSend(conn, "hello", hAddress(1)))
	}
}

// A closed UDP session leaves its connection idle: it was counted as in use for good, so the
// connection was never closed.
func TestH_UDPSessionReleasesItsConnection(t *testing.T) {
	client := hEchoServer(t, 30*time.Second, false)
	conn, err := client.ListenPacket(t.Context())
	require.NoError(t, err)
	quicConn := client.conn
	client.CloseIdleConnections()
	require.True(t, quicConn.active(), "closed while in use")
	conn.Close()
	conn.Close()
	client.CloseIdleConnections()
	require.False(t, quicConn.active())
}

// A UDP session ends with its connection; its reader waited for a packet that could not come.
func TestH_UDPSessionEndsWithItsConnection(t *testing.T) {
	client := hEchoServer(t, 30*time.Second, false)
	conn, err := client.ListenPacket(t.Context())
	require.NoError(t, err)
	client.Close()
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	_, _, err = conn.ReadFrom(make([]byte, 16))
	require.Error(t, err)
	require.NotErrorIs(t, err, os.ErrDeadlineExceeded, "the reader still waited")
}

// hFloodHandler answers each UDP session from new addresses until it fails.
type hFloodHandler struct {
	hEchoHandler
	stopped chan int
}

func (h hFloodHandler) NewPacketConnectionEx(ctx context.Context, conn N.PacketConn, source M.Socksaddr, destination M.Socksaddr, onClose N.CloseHandlerFunc) {
	for i := 0; ; i++ {
		buffer := buf.NewPacket()
		buffer.WriteString("hello")
		if conn.WritePacket(buffer, hAddress(i)) != nil {
			h.stopped <- i
			return
		}
	}
}

// A server that waits for a free stream of an older client, which allows 100, ends the wait and frees
// the streams when the client closes the session. Both waited for each other, and no other UDP
// session of the connection got a stream after that.
func TestH_ServerStreamsAreFreedOnClose(t *testing.T) {
	stopped := make(chan int, 1)
	client, _ := hServer(t, hFloodHandler{stopped: stopped}, 30*time.Second, false, true)
	client.quicConfig.MaxIncomingUniStreams = 10
	for range 3 {
		netConn, err := client.ListenPacket(t.Context())
		require.NoError(t, err)
		conn := netConn.(N.NetPacketConn)
		require.NoError(t, hSend(conn, "hello", hAddress(0)))
		require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
		for range 10 {
			buffer := buf.NewPacket()
			_, err = conn.ReadPacket(buffer)
			buffer.Release()
			require.NoError(t, err)
		}
		conn.Close()
		select {
		case sent := <-stopped:
			require.Equal(t, 10, sent)
		case <-time.After(5 * time.Second):
			t.Fatal("the server still waits for a stream")
		}
	}
}

// The datagrams a server holds for ids nobody named are bounded, and are not given to a later session.
// It held 32 for each of 65536 ids until the connection ended.
func TestH_ServerBoundsUnnamedDatagrams(t *testing.T) {
	conn := &serverConn{recv: make(map[uint16]*serverRecvSlot)}
	for id := range uint16(1000) {
		for range 40 {
			conn.feed(id, []byte("old"))
		}
	}
	require.Equal(t, maxPendingPackets, conn.pending.count)
	require.Empty(t, conn.recv)
	for _, held := range conn.pending.ids {
		held.since = held.since.Add(-maxPendingAge - time.Second)
	}
	association := &serverAssociation{input: make(chan serverPacket, 64), closed: make(chan struct{})}
	conn.storeTarget(1, association, hAddress(1))
	require.Empty(t, association.input)

	conn.feed(2, []byte("early")) // one that overtook its name
	conn.storeTarget(2, association, hAddress(2))
	require.Equal(t, serverPacket{data: []byte("early"), address: hAddress(2)}, <-association.input)
}

// A stream whose id is never named does not wait for good.
func TestH_ServerStreamWithoutNameEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn := &serverConn{ctx: t.Context(), recv: make(map[uint16]*serverRecvSlot)}
		_, _, err := conn.waitTarget(7)
		require.Error(t, err)
		require.Empty(t, conn.recv)
	})
}
