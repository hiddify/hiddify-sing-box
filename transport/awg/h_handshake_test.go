package awg

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

type hAnyPortDialer struct{ hLoopbackDialer }

func (*hAnyPortDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return net.ListenPacket("udp4", "127.0.0.1:0")
}

// hiddify-app#3039: a peer given its address gets one handshake there. It got two within
// milliseconds: it refused the second, and its answer to the first was no longer awaited, so the
// tunnel stayed down until the retry 5 seconds later. A move to a fallback address did the same.
func TestH_OneHandshakeForEachAddress(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	peerKey, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	for range 10 {
		peer, listenErr := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, listenErr)
		publicKey := hKeyHex(peerKey.PublicKey())
		client, newErr := NewDevice(context.Background(), logger.NOP(), &hAnyPortDialer{}, "private_key="+hKeyHex(key)+
			"\npublic_key="+publicKey+"\nallowed_ip=0.0.0.0/0", DeviceOpts{
			Address: []netip.Prefix{netip.MustParsePrefix("10.79.0.2/32")}, MTU: 1408, MTUDiscovery: true, PeerPending: true,
		})
		require.NoError(t, newErr)
		require.NoError(t, client.Start(adapter.StartStateStart))
		// a packet that waits for the tunnel, as those of the MTU discovery do
		packets, dialErr := client.ListenPacket(context.Background(), M.ParseSocksaddr("10.79.0.1:53"))
		require.NoError(t, dialErr)
		_, err = packets.WriteTo([]byte("waiting"), M.ParseSocksaddr("10.79.0.1:53").UDPAddr())
		require.NoError(t, err)
		time.Sleep(20 * time.Millisecond)

		// the last handshake sent is older than 5 seconds: the packets that wait may start one
		waiting := func() {
			client.awgDevice.LookupPeer(client.path.publicKey).ExpireCurrentKeypairs()
		}
		waiting()
		require.NoError(t, client.SetPeerEndpoint(publicKey, []netip.AddrPort{peer.LocalAddr().(*net.UDPAddr).AddrPort()}, true))
		require.Equal(t, 1, hCountHandshakes(t, peer))

		moved, listenErr := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, listenErr)
		waiting()
		require.NoError(t, client.path.connectTo(moved.LocalAddr().(*net.UDPAddr).AddrPort()))
		require.Equal(t, 1, hCountHandshakes(t, moved))
		require.False(t, client.HasHandshake())
		require.NoError(t, client.Close())
		peer.Close()
		moved.Close()
	}
}

// hCountHandshakes counts the handshake initiations that peer gets in a moment.
func hCountHandshakes(t *testing.T, peer net.PacketConn) int {
	t.Helper()
	require.NoError(t, peer.SetReadDeadline(time.Now().Add(300*time.Millisecond)))
	buffer, count := make([]byte, 2048), 0
	for {
		n, _, err := peer.ReadFrom(buffer)
		if err != nil {
			return count
		}
		if n == 148 && buffer[0] == 1 {
			count++
		}
	}
}
