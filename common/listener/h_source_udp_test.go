package listener

import (
	"net"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

type sourcesConn struct {
	net.PacketConn
	from []string
}

func (c *sourcesConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(c.from) == 0 {
		return 0, nil, net.ErrClosed
	}
	from := c.from[0]
	c.from = c.from[1:]
	return copy(p, from), net.UDPAddrFromAddrPort(netip.MustParseAddrPort(from)), nil
}

// private_source_only was for TCP alone: a UDP server meant for the local network answered the internet.
func TestH_SourceFilterUDP(t *testing.T) {
	all := []string{"198.51.100.7:1", "192.168.1.5:1", "[::ffff:8.8.8.8]:1", "192.168.1.9:1", "127.0.0.1:1"}
	for _, test := range []struct {
		options option.ListenOptions
		want    []string
	}{
		{option.ListenOptions{}, all},
		{option.ListenOptions{PrivateSourceOnly: true}, []string{"192.168.1.5:1", "192.168.1.9:1", "127.0.0.1:1"}},
		{option.ListenOptions{AllowedSourceIPs: &badoption.Listable[netip.Prefix]{netip.MustParsePrefix("192.168.1.9/32")}}, []string{"192.168.1.9:1"}},
	} {
		l := &Listener{listenOptions: test.options}
		conn, err := l.hFilterSource(&sourcesConn{from: all}, nil)
		require.NoError(t, err)
		var got []string
		p := make([]byte, 100)
		for {
			n, _, err := conn.ReadFrom(p)
			if err != nil {
				break
			}
			got = append(got, string(p[:n]))
		}
		require.Equal(t, test.want, got)

		var buffers []*buf.Buffer
		var sources []M.Socksaddr
		for _, from := range all {
			buffers, sources = append(buffers, buf.As([]byte(from)).ToOwned()), append(sources, M.ParseSocksaddr(from))
		}
		buffers, sources = l.hAllowed(buffers, sources)
		require.Len(t, sources, len(test.want))
		for i, buffer := range buffers {
			require.Equal(t, test.want[i], string(buffer.Bytes()))
			buffer.Release()
		}
	}
}

// Who asks which address a packet came to, as IKEv2 does, still can, and OpenVPN's wrapper goes around the socket itself.
func TestH_SourceFilterKeepsTheSocket(t *testing.T) {
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	defer socket.Close()
	l := &Listener{listenOptions: option.ListenOptions{AllowedSourceIPs: &badoption.Listable[netip.Prefix]{netip.MustParsePrefix("127.0.0.2/32")}}}
	conn, err := l.hFilterSource(socket, nil)
	require.NoError(t, err)
	messages, ok := conn.(hMessageConn)
	require.True(t, ok)
	found, ok := common.Cast[*net.UDPConn](conn)
	require.True(t, ok)
	require.Same(t, socket, found)

	wrapped := HWrapUDP(conn, func(inner *net.UDPConn) net.PacketConn { require.Same(t, socket, inner); return inner })
	_, filtered := wrapped.(*hSourceMessageConn)
	require.True(t, filtered)
	require.Same(t, socket, HWrapUDP(socket, func(inner *net.UDPConn) net.PacketConn { return inner }))

	for _, from := range []string{"127.0.0.1", "127.0.0.2"} {
		sender, err := net.DialUDP("udp4", &net.UDPAddr{IP: net.ParseIP(from)}, socket.LocalAddr().(*net.UDPAddr))
		require.NoError(t, err)
		defer sender.Close()
		_, err = sender.Write([]byte(from))
		require.NoError(t, err)
	}
	p := make([]byte, 100)
	n, _, _, _, err := messages.ReadMsgUDPAddrPort(p, nil)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.2", string(p[:n]))
}
