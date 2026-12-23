package wireguard

import (
	"context"
	"net"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

type hUDPDialer struct{}

func (hUDPDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	return new(net.Dialer).DialContext(ctx, network, destination.String())
}

func (hUDPDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

// A fallback address gets one handshake after the move. It got two within milliseconds: a peer
// refuses the second, and its answer to the first was no longer awaited, so that the tunnel stayed
// down until the retry 5 seconds later.
func TestH_MoveStartsOneHandshake(t *testing.T) {
	for range 10 {
		peer, err := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, err)
		address := peer.LocalAddr().(*net.UDPAddr).AddrPort()
		ctx, cancel := context.WithCancel(pause.WithDefaultManager(service.ContextWithDefaultRegistry(context.Background())))
		ep := hStalledEndpoint(t, ctx, hUDPDialer{}, address)
		require.NoError(t, ep.Start(false))
		require.NoError(t, ep.Start(true))
		time.Sleep(50 * time.Millisecond) // the first address is dialed, and was sent a handshake
		// the discovery that began with the start is over, as it is when a move is due
		ep.mtuProbe.stop()
		// the last handshake is older than 5 seconds: the packets that wait may start one
		wgPeer, loaded := ep.device.Load().LookupActivePeer(ep.peers[0].publicKey)
		require.True(t, loaded)
		wgPeer.ExpireCurrentKeypairs()

		require.True(t, ep.moveTo(ep.clientBind.Load(), address))
		require.NoError(t, peer.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
		buffer, count := make([]byte, 2048), 0
		for {
			n, _, readErr := peer.ReadFrom(buffer)
			if readErr != nil {
				break
			}
			if n == 148 && buffer[0] == 1 {
				count++
			}
		}
		ep.Close()
		cancel()
		peer.Close()
		require.Equal(t, 1, count)
	}
}
