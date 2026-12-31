package masque

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

func TestH_OpenerParse(t *testing.T) {
	for _, value := range []string{"", "off", " OFF "} {
		opener, err := ParseOpener(value, 0, 0)
		require.NoError(t, err)
		require.False(t, opener.Enabled())
	}
	opener, err := ParseOpener("auto", 0, 0)
	require.NoError(t, err)
	require.Equal(t, Opener{STUN: true, QUICv2: true, Wait: DefaultOpenerWait, Refresh: DefaultOpenerRefresh}, opener)
	opener, err = ParseOpener("stun", time.Second, -1)
	require.NoError(t, err)
	require.Equal(t, Opener{STUN: true, Wait: time.Second, Refresh: -1}, opener)
	opener, err = ParseOpener("quic-v2", 0, 0)
	require.NoError(t, err)
	require.Equal(t, "quic-v2", opener.String())
	_, err = ParseOpener("foo", 0, 0)
	require.ErrorContains(t, err, "unknown opener")
}

// hRecorder is a UDP endpoint that keeps the packets it gets and when, and answers a QUIC v2
// packet when answer is set.
type hRecorder struct {
	conn    *net.UDPConn
	packets chan hRecorded
}

type hRecorded struct {
	data []byte
	at   time.Time
}

func hNewRecorder(t *testing.T, answer bool) *hRecorder {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	recorder := &hRecorder{conn: conn, packets: make(chan hRecorded, 64)}
	go func() {
		buffer := make([]byte, 65535)
		for {
			n, addr, err := conn.ReadFrom(buffer)
			if err != nil {
				return
			}
			data := append([]byte(nil), buffer[:n]...)
			recorder.packets <- hRecorded{data, time.Now()}
			if answer && n > 5 && binary.BigEndian.Uint32(data[1:]) == 0x6b3343cf {
				_, _ = conn.WriteTo([]byte{0x80, 0, 0, 0, 0}, addr) // a version negotiation, enough to answer
			}
		}
	}()
	return recorder
}

func (r *hRecorder) next(t *testing.T) hRecorded {
	select {
	case packet := <-r.packets:
		return packet
	case <-time.After(3 * time.Second):
		t.Fatal("no packet")
		return hRecorded{}
	}
}

func isSTUN(packet []byte) bool {
	return len(packet) >= 20 && binary.BigEndian.Uint32(packet[4:]) == 0x2112a442
}

// The HTTP/3 leg sends STUN, STUN and the QUIC v2 packet before its QUIC v1 Initial; an answer
// ends the wait early, no answer costs about Wait.
func TestH_OpenerGoesBeforeInitial(t *testing.T) {
	for _, answer := range []bool{true, false} {
		recorder := hNewRecorder(t, answer)
		wait := 400 * time.Millisecond
		tunnel := &Tunnel{options: TunnelOptions{Dialer: N.SystemDialer, Opener: Opener{STUN: true, QUICv2: true, Wait: wait, Refresh: DefaultOpenerRefresh}}}
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		go func() {
			_, _, _, _, _ = ConnectTunnel(ctx, tunnel.legDialer(false), hClientTLS(t), DefaultQuicConfig(0, 0), DefaultConnectURI, recorder.conn.LocalAddr(), false)
		}()
		first, second, bait, initial := recorder.next(t), recorder.next(t), recorder.next(t), recorder.next(t)
		cancel()
		require.True(t, isSTUN(first.data))
		require.True(t, isSTUN(second.data))
		require.Equal(t, uint32(0x6b3343cf), binary.BigEndian.Uint32(bait.data[1:]))
		require.Equal(t, byte(0xc0), initial.data[0]&0xc0, "a long header")
		require.Equal(t, uint32(1), binary.BigEndian.Uint32(initial.data[1:]), "QUIC v1")
		delay := initial.at.Sub(bait.at)
		if answer {
			require.Less(t, delay, wait/2)
		} else {
			require.GreaterOrEqual(t, delay, wait-50*time.Millisecond)
			require.Less(t, delay, wait+time.Second)
		}
	}
}

// The opener goes again before a packet that follows Refresh of nothing sent; never with a
// negative Refresh.
func TestH_OpenerRefreshAfterIdle(t *testing.T) {
	recorder := hNewRecorder(t, false)
	dialer := OpenerDialer(N.SystemDialer, Opener{STUN: true, Refresh: 100 * time.Millisecond})
	destination := M.SocksaddrFromNet(recorder.conn.LocalAddr())
	conn, err := dialer.ListenPacket(context.Background(), destination)
	require.NoError(t, err)
	defer conn.Close()
	require.True(t, isSTUN(recorder.next(t).data))
	require.True(t, isSTUN(recorder.next(t).data))
	for _, payload := range []string{"a", "b"} {
		_, err = conn.WriteTo([]byte(payload), destination.UDPAddr())
		require.NoError(t, err)
		require.Equal(t, payload, string(recorder.next(t).data))
	}
	time.Sleep(150 * time.Millisecond)
	_, err = conn.WriteTo([]byte("c"), destination.UDPAddr())
	require.NoError(t, err)
	require.True(t, isSTUN(recorder.next(t).data))
	require.True(t, isSTUN(recorder.next(t).data))
	require.Equal(t, "c", string(recorder.next(t).data))

	never := OpenerDialer(N.SystemDialer, Opener{STUN: true, Refresh: -1})
	conn, err = never.ListenPacket(context.Background(), destination)
	require.NoError(t, err)
	defer conn.Close()
	require.IsType(t, &net.UDPConn{}, conn, "nothing to send again: the socket itself")
	recorder.next(t)
	recorder.next(t)
}

// Off, the dialer is the same; HTTP/2 never gets the opener.
func TestH_OpenerOffUntouched(t *testing.T) {
	require.Equal(t, N.SystemDialer, OpenerDialer(N.SystemDialer, Opener{}))
	tunnel := &Tunnel{options: TunnelOptions{Dialer: N.SystemDialer, Opener: Opener{STUN: true}}}
	require.Equal(t, N.SystemDialer, tunnel.legDialer(true))
	require.NotEqual(t, N.SystemDialer, tunnel.legDialer(false))
	tunnel.options.Opener = Opener{}
	require.Equal(t, N.SystemDialer, tunnel.legDialer(false))
}
