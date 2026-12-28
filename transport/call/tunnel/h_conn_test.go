package tunnel

import (
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/transport/internal/recvqueue"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func hJoinerBridge() (*RelayBridge, *hTunnel) {
	tunnel := &hTunnel{}
	bridge := NewJoinerBridge(tunnel, log.NewNOPFactory().Logger())
	bridge.MarkReady()
	return bridge, tunnel
}

// A connection that is being opened when the tunnel drops, is replaced, or is refused by a close,
// fails at once, and one that is never answered fails after a while. They hung for good.
func TestH_DialEndsWithTheTunnel(t *testing.T) {
	for name, end := range map[string]func(*RelayBridge, *hTunnel){
		"close":    func(bridge *RelayBridge, _ *hTunnel) { bridge.Close() },
		"dropped":  func(bridge *RelayBridge, _ *hTunnel) { bridge.handleTunnelClose() },
		"swapped":  func(bridge *RelayBridge, _ *hTunnel) { bridge.SwapTunnel(&hTunnel{}) },
		"refused":  func(_ *RelayBridge, tunnel *hTunnel) { tunnel.receive(1, MsgClose, nil) },
		"no reply": func(*RelayBridge, *hTunnel) { time.Sleep(time.Minute) },
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				bridge, tunnel := hJoinerBridge()
				failed := make(chan error, 1)
				go func() {
					_, err := bridge.DialContext(context.Background(), "example.com:443")
					failed <- err
				}()
				synctest.Wait()
				end(bridge, tunnel)
				synctest.Wait()
				select {
				case err := <-failed:
					require.Error(t, err)
				default:
					bridge.conns.Range(func(_, conn any) bool { conn.(*tunnelConn).rdy <- io.EOF; return true })
					t.Fatal("the dial hangs")
				}
			})
		})
	}
}

// A bridge that closes before its tunnel is ready ends the dials that wait for it.
func TestH_DialBeforeReadyEndsWithTheBridge(t *testing.T) {
	bridge := NewJoinerBridge(&hTunnel{}, log.NewNOPFactory().Logger())
	time.AfterFunc(20*time.Millisecond, bridge.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	_, err := bridge.DialContext(ctx, "example.com:443")
	require.Error(t, err)
	require.NoError(t, ctx.Err())
}

// What the other side sent and closed right after connecting is still read.
func TestH_ShortAnswerIsRead(t *testing.T) {
	bridge, tunnel := hJoinerBridge()
	for id := uint32(1); id < 100; id++ {
		time.AfterFunc(0, func() {
			for len(tunnel.sentTypes(id)) == 0 {
				time.Sleep(100 * time.Microsecond)
			}
			tunnel.receive(id, MsgConnectOK, nil)
			tunnel.receive(id, MsgData, []byte("bye"))
			tunnel.receive(id, MsgClose, nil)
		})
		conn, err := bridge.DialContext(t.Context(), "example.com:443")
		require.NoError(t, err)
		got, err := io.ReadAll(conn)
		require.NoError(t, err)
		require.Equal(t, "bye", string(got))
	}
}

// Each datagram reaches the destination as it was sent, in order. The ones that waited together were
// read as one.
func TestH_CreatorKeepsDatagramsApart(t *testing.T) {
	conns := make(chan net.Conn, 1)
	tunnel := &hTunnel{}
	bridge := NewCreatorBridge(tunnel, AcceptHandlers{
		UDP: func(conn net.Conn, _ string) { conns <- conn },
	}, log.NewNOPFactory().Logger())
	defer bridge.Close()
	for i := range 50 {
		tunnel.receive(1, MsgUDP, hUDPPayload("1.1.1.1:53", fmt.Sprint("packet ", i)))
	}
	conn := <-conns
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	buffer := make([]byte, 1500)
	for i := range 50 {
		n, err := conn.Read(buffer)
		require.NoError(t, err)
		require.Equal(t, fmt.Sprint("packet ", i), string(buffer[:n]))
	}
	// and a reader that is away does not make them pile up
	for range 10 * packetQueueSize {
		tunnel.receive(1, MsgUDP, hUDPPayload("1.1.1.1:53", "x"))
	}
	conn.SetReadDeadline(time.Now().Add(50 * time.Millisecond))
	count := 0
	for {
		if _, err := conn.Read(buffer); err != nil {
			require.ErrorIs(t, err, os.ErrDeadlineExceeded)
			break
		}
		count++
	}
	require.Equal(t, packetQueueSize, count)
}

// One UDP socket talks to several destinations, and an answer has the address it came from.
func TestH_JoinerPacketConnHasManyDestinations(t *testing.T) {
	bridge, tunnel := hJoinerBridge()
	defer bridge.Close()
	conn, err := bridge.ListenPacket(t.Context(), "1.1.1.1:3478")
	require.NoError(t, err)
	send := func(destination string) {
		_, err := conn.WriteTo([]byte("to "+destination), M.ParseSocksaddr(destination))
		require.NoError(t, err)
	}
	send("1.1.1.1:3478")
	send("2.2.2.2:5000")
	send("[2001:db8::1]:5000") // the tunnel does not carry it; the socket goes on
	send("example.com:5000")
	send("1.1.1.1:3478")
	sent := map[string]uint32{}
	ids := map[uint32]int{}
	tunnel.access.Lock()
	for _, frame := range tunnel.sent {
		DecodeFrames(frame, func(id uint32, msgType byte, payload []byte) {
			require.Equal(t, MsgUDP, msgType)
			length := int(payload[0])
			destination := string(payload[1 : 1+length])
			require.Equal(t, "to "+destination, string(payload[1+length:]))
			sent[destination] = id
			ids[id]++
		})
	}
	tunnel.access.Unlock()
	require.Len(t, sent, 3)
	require.Equal(t, 2, ids[sent["1.1.1.1:3478"]])
	require.Len(t, ids, 3)

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	for destination, id := range sent {
		tunnel.receive(id, MsgUDPReply, []byte(destination))
		buffer := make([]byte, 100)
		n, from, err := conn.ReadFrom(buffer)
		require.NoError(t, err)
		require.Equal(t, destination, string(buffer[:n]))
		require.Equal(t, destination, from.String())
	}
	conn.SetReadDeadline(time.Now())
	_, _, err = conn.ReadFrom(nil)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)

	conn.Close()
	for _, id := range sent {
		types := tunnel.sentTypes(id)
		require.Equal(t, MsgClose, types[len(types)-1])
	}
	_, err = conn.WriteTo([]byte("x"), M.ParseSocksaddr("1.1.1.1:3478"))
	require.Error(t, err)
}

// A socket that talks to very many destinations (a torrent) keeps an id for the last ones.
func TestH_JoinerPacketConnIsBounded(t *testing.T) {
	bridge, tunnel := hJoinerBridge()
	defer bridge.Close()
	conn, err := bridge.ListenPacket(t.Context(), "1.1.1.1:1")
	require.NoError(t, err)
	for port := range 2 * maxUDPDestinations {
		_, err = conn.WriteTo([]byte("x"), M.ParseSocksaddrHostPort("1.1.1.1", uint16(port+1)))
		require.NoError(t, err)
	}
	count := 0
	bridge.udpClients.Range(func(any, any) bool { count++; return true })
	require.Equal(t, maxUDPDestinations, count)
	require.Equal(t, []byte{MsgUDP, MsgClose}, tunnel.sentTypes(1))
}

// A connection whose reader stopped keeps a bounded amount and is then ended, and only it: the memory
// grew with everything the other side sent.
func TestH_UnreadConnectionIsBounded(t *testing.T) {
	bridge, tunnel := hJoinerBridge()
	defer bridge.Close()
	open := func(id uint32) net.Conn {
		time.AfterFunc(10*time.Millisecond, func() { tunnel.receive(id, MsgConnectOK, nil) })
		conn, err := bridge.DialContext(t.Context(), "example.com:443")
		require.NoError(t, err)
		return conn
	}
	paused, other := open(1), open(2)
	chunk := []byte(strings.Repeat("x", 32<<10))
	for range 2 * recvqueue.MaxQueue / len(chunk) {
		tunnel.receive(1, MsgData, chunk)
	}
	require.Eventually(t, func() bool {
		types := tunnel.sentTypes(1)
		return types[len(types)-1] == MsgClose
	}, 5*time.Second, time.Millisecond, "the other side was not told")
	_, err := paused.Read(chunk)
	require.ErrorIs(t, err, recvqueue.ErrOverflow)

	tunnel.receive(2, MsgData, []byte("hello"))
	other.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := other.Read(chunk)
	require.NoError(t, err)
	require.Equal(t, "hello", string(chunk[:n]))
	other.SetReadDeadline(time.Now().Add(20 * time.Millisecond))
	_, err = other.Read(chunk)
	require.ErrorIs(t, err, os.ErrDeadlineExceeded)
}
