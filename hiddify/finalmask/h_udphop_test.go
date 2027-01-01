package finalmask

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/sagernet/sing-box/hiddify/porthop"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// The mode packetLocal of GFW-knocker's Xray-core failed as an invalid mode (hiddify-core#319).
func TestH_UDPHopPacketLocalSettings(t *testing.T) {
	build := func(settings string) (*Masks, error) {
		return Build(parseOptions(t, `{"udp":[{"type":"udphop","settings":`+settings+`}]}`))
	}
	usual := porthop.Range{From: 6, To: 10}
	for settings, want := range map[string]packetLocalMask{
		`{"mode":"packetLocal"}`:                               {options: porthop.Options{Packets: usual}},
		`{"mode":"packetlocal","packets":4,"remotePorts":"5"}`: {options: porthop.Options{Packets: porthop.Range{From: 4, To: 4}}},
		`{"mode":"packetLocal","packets":"4-6","packetsReceived":"3-4","resendAfter":"300-400"}`: {options: porthop.Options{Packets: porthop.Range{From: 4, To: 6}, Received: porthop.Range{From: 3, To: 4}, Resend: porthop.Range{From: 300, To: 400}}},
		`{"mode":"packetLocal,perConnRemote","remotePorts":"5-6"}`:                               {options: porthop.Options{Packets: usual}, ports: []uint32{5, 6}},
		`{"mode":"intervalRemote,packetLocal","interval":"5-9","remoteIPs":["192.0.2.0/24"]}`:    {options: porthop.Options{Packets: usual, Interval: porthop.Range{From: 5, To: 9}}, addresses: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}},
	} {
		masks, err := build(settings)
		require.NoError(t, err, settings)
		require.Equal(t, &want, masks.udp[0], settings)
	}
	for _, settings := range []string{
		`{"mode":"packetLocal,intervalLocal"}`,
		`{"mode":"packetLocal,sometimes"}`,
		`{"mode":"packetLocal","packets":"0-5"}`,
		`{"mode":"packetLocal","packetsReceived":"0-4"}`,
		`{"mode":"packetLocal","resendAfter":50}`,
		`{"mode":"intervalLocal","packets":8}`,
		`{"mode":"intervalLocal","packetsReceived":4}`,
		`{"mode":"intervalLocal","resendAfter":400}`,
		`{"mode":""}`,
	} {
		_, err := build(settings)
		require.Error(t, err, settings)
	}
}

func TestH_UDPHopRandomAddress(t *testing.T) {
	for _, text := range []string{"192.0.2.128/25", "10.1.0.0/15", "192.0.2.7/32", "2001:db8::/33", "0.0.0.0/0"} {
		prefix := netip.MustParsePrefix(text)
		seen := map[netip.Addr]bool{}
		for range 100 {
			address := randomAddress(prefix)
			require.True(t, prefix.Contains(address), "%s in %s", address, prefix)
			seen[address] = true
		}
		require.Equal(t, !prefix.IsSingleIP(), len(seen) > 1, text)
	}
}

// A server sees a new client port after the packets, its answers to any of them arrive, and a packet without an answer
// comes again. The mask before it still changes each packet once.
func TestH_UDPHopPacketLocal(t *testing.T) {
	server, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer server.Close()
	masks, err := Build(parseOptions(t, `{"udp":[{"type":"salamander","settings":{"password":"secret"}},{"type":"udphop","settings":{"mode":"packetLocal","packets":3,"resendAfter":200}}]}`))
	require.NoError(t, err)
	serverMasks, err := Build(parseOptions(t, `{"udp":[{"type":"salamander","settings":{"password":"secret"}}]}`))
	require.NoError(t, err)
	masked, err := serverMasks.WrapPacketConnServer(server)
	require.NoError(t, err)
	conn, err := dial(t.Context(), masks, N.NetworkUDP, M.SocksaddrFromNet(server.LocalAddr()))
	require.NoError(t, err)
	defer conn.Close()

	var clients []string
	take := func(want string) net.Addr {
		buffer := make([]byte, 64)
		require.NoError(t, server.SetReadDeadline(time.Now().Add(5*time.Second)))
		n, from, err := masked.ReadFrom(buffer)
		require.NoError(t, err)
		require.Equal(t, want, string(buffer[:n]))
		if len(clients) == 0 || clients[len(clients)-1] != from.String() {
			clients = append(clients, from.String())
		}
		return from
	}
	var first net.Addr
	reply := make([]byte, 64)
	for i := range 9 {
		_, err = conn.Write([]byte("ping"))
		require.NoError(t, err)
		from := take("ping")
		if i == 0 {
			first = from
		}
		_, err = masked.WriteTo([]byte("pong"), first)
		require.NoError(t, err)
		n, err := conn.Read(reply)
		require.NoError(t, err)
		require.Equal(t, "pong", string(reply[:n]))
	}
	require.Len(t, clients, 3)
	_, err = conn.Write([]byte("lost"))
	require.NoError(t, err)
	take("lost")
	take("lost")
	require.Len(t, clients, 5)
}
