package awg

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// A silent peer gets the first handshake and two quick ones, then the device's own pace: more would
// drop the answers of a slow peer. With the user's own rekey_timeout there is no quick one.
func TestH_FirstHandshakeIsRetriedTwice(t *testing.T) {
	retry := handshakeRetry
	handshakeRetry = 100 * time.Millisecond
	defer func() { handshakeRetry = retry }()
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	for config, expected := range map[string]int{"": 3, "\nrekey_timeout=5": 1} {
		peer, listenErr := net.ListenPacket("udp4", "127.0.0.1:0")
		require.NoError(t, listenErr)
		client, newErr := NewDevice(context.Background(), logger.NOP(), &hAnyPortDialer{}, "private_key="+hKeyHex(key)+config+
			"\npublic_key="+hKeyHex(hPublicKey(t))+"\nendpoint="+peer.LocalAddr().String()+"\nallowed_ip=0.0.0.0/0", DeviceOpts{
			Address: []netip.Prefix{netip.MustParsePrefix("10.79.0.2/32")}, MTU: 1408, Peer: peer.LocalAddr().(*net.UDPAddr).AddrPort(),
		})
		require.NoError(t, newErr)
		require.NoError(t, client.Start(adapter.StartStateStart))
		client.StartHandshake()
		count := hCountHandshakes(t, peer)
		require.NoError(t, client.Close())
		require.Equal(t, expected, count, config)
		peer.Close()
	}
}

func hPublicKey(t *testing.T) wgtypes.Key {
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	return key.PublicKey()
}

// A handshake that is through leaves its session alone: no retry replaces it.
func TestH_AnsweredHandshakeIsNotRetried(t *testing.T) {
	retry := handshakeRetry
	handshakeRetry = 200 * time.Millisecond
	defer func() { handshakeRetry = retry }()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, client, _ := hStartTunnelPair(t, ctx, "")
	client.path.device.path.startHandshake(false)
	started := time.Now()
	require.True(t, client.WaitHandshake(ctx, 3*time.Second))
	require.Less(t, time.Since(started), 100*time.Millisecond, "told by the packet, not by the clock")
	first := client.lastHandshake()
	time.Sleep(3 * handshakeRetry)
	require.Equal(t, first, client.lastHandshake())
}
