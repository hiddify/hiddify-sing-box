package proxyproto

import (
	"net"
	"net/netip"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"

	"github.com/pires/go-proxyproto"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/ipv4"
)

func announcement(t *testing.T, client string) []byte {
	header := &proxyproto.Header{
		Version: 2, Command: proxyproto.PROXY, TransportProtocol: proxyproto.UDPv4,
		SourceAddr:      net.UDPAddrFromAddrPort(netip.MustParseAddrPort(client)),
		DestinationAddr: net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.1:443")),
	}
	packet, err := header.Format()
	require.NoError(t, err)
	return packet
}

func TestH_UDPAnnouncement(t *testing.T) {
	server, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.MustParseAddrPort("127.0.0.1:0")))
	require.NoError(t, err)
	defer server.Close()
	conn := NewPacketConn("in", server)
	relay, err := net.DialUDP("udp4", nil, server.LocalAddr().(*net.UDPAddr))
	require.NoError(t, err)
	defer relay.Close()
	source := M.SocksaddrFromNet(relay.LocalAddr())
	require.Equal(t, source, Source("in", source), "nobody was announced")

	send := func(packets ...[]byte) {
		for _, packet := range packets {
			_, err := relay.Write(packet)
			require.NoError(t, err)
		}
	}
	buffer := make([]byte, 1500)
	require.NoError(t, server.SetReadDeadline(time.Now().Add(5*time.Second)))

	// Hidden from the protocol, also twice; the address of the socket stays that of the relay.
	send(announcement(t, "198.51.100.7:1234"), announcement(t, "198.51.100.7:1234"), []byte("first"))
	n, addr, err := conn.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, "first", string(buffer[:n]))
	require.Equal(t, relay.LocalAddr().String(), addr.String())
	require.Equal(t, "198.51.100.7:1234", Source("in", source).String())

	// The same port for somebody else.
	send(announcement(t, "203.0.113.9:99"), []byte("second"))
	n, _, err = conn.ReadFromUDPAddrPort(buffer)
	require.NoError(t, err)
	require.Equal(t, "second", string(buffer[:n]))
	require.Equal(t, "203.0.113.9:99", Source("in", source).String())

	// With what comes beside a packet, as IKEv2 reads.
	send(announcement(t, "203.0.113.10:99"), []byte("beside"))
	n, _, _, _, err = conn.ReadMsgUDPAddrPort(buffer, nil)
	require.NoError(t, err)
	require.Equal(t, "beside", string(buffer[:n]))
	require.Equal(t, "203.0.113.10:99", Source("in", source).String())

	// In a batch, as quic-go reads.
	send(announcement(t, "198.51.100.8:5"), []byte("third"))
	messages := make([]ipv4.Message, 4)
	for i := range messages {
		messages[i].Buffers = [][]byte{make([]byte, 1500)}
	}
	var got []string
	for len(got) < 2 {
		n, err := conn.ReadBatch(messages, 0)
		require.NoError(t, err)
		for _, message := range messages[:n] {
			got = append(got, string(message.Buffers[0][:message.N]))
		}
	}
	require.Equal(t, []string{"", "third"}, got)
	require.Equal(t, "198.51.100.8:5", Source("in", source).String())

	// Data that only begins like a header is data.
	odd := append(announcement(t, "198.51.100.9:5"), 'x')
	send(odd, announcement(t, "198.51.100.9:5")[:20])
	n, _, err = conn.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, odd, buffer[:n])
	n, _, err = conn.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, 20, n)
	require.Equal(t, "198.51.100.8:5", Source("in", source).String())

	// The same port is somebody else for another inbound.
	require.Equal(t, source, Source("other", source))

	// One that is used stays, one that is not is forgotten as others come.
	value, _ := udpClients.Load(udpClientKey{"in", source.AddrPort()})
	value.(*udpClient).used.Store(time.Now().Add(-2 * udpClientTimeout).UnixNano())
	Source("in", source)
	forgetUDPClients(time.Now().Add(-udpClientTimeout))
	require.NotEqual(t, source, Source("in", source))
	value.(*udpClient).used.Store(time.Now().Add(-2 * udpClientTimeout).UnixNano())
	udpClientsSwept.Store(0)
	require.True(t, announced("in", announcement(t, "198.51.100.1:1"), net.UDPAddrFromAddrPort(netip.MustParseAddrPort("192.0.2.9:9"))))
	require.Equal(t, source, Source("in", source))

	forgetUDPClients(time.Now().Add(time.Minute))
	require.Equal(t, source, Source("in", source))
	require.Zero(t, udpClientsNow.Load())
}
