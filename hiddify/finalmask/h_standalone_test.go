package finalmask

import (
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
)

// hScriptedSocket gives its packets one after another, then is closed. It can not send to port 0, as a real one.
type hScriptedSocket struct {
	net.PacketConn
	packets []hScriptedPacket
	sent    []string
}

type hScriptedPacket struct {
	content string
	from    *net.UDPAddr
}

func (s *hScriptedSocket) ReadFrom(p []byte) (int, net.Addr, error) {
	if len(s.packets) == 0 {
		return 0, nil, net.ErrClosed
	}
	packet := s.packets[0]
	s.packets = s.packets[1:]
	return copy(p, packet.content), packet.from, nil
}

func (s *hScriptedSocket) WriteTo(p []byte, to net.Addr) (int, error) {
	if to.(*net.UDPAddr).Port == 0 {
		return 0, errors.New("invalid argument")
	}
	s.sent = append(s.sent, string(p))
	return len(p), nil
}

func (s *hScriptedSocket) LocalAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

// One header packet that the server can not answer does not end the socket of all its clients.
func TestH_StandaloneHeaderSurvivesAFailedAnswer(t *testing.T) {
	masks, err := Build(parseOptions(t, `{"udp":[{"type":"header-custom","settings":{"mode":"standalone",
		"client":[{"type":"base64","packet":"AAEC"}], "server":[{"type":"base64","packet":"AwQ="}]}}]}`))
	require.NoError(t, err)
	client, spoofed := &net.UDPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4}, &net.UDPAddr{IP: net.IPv4(192, 0, 2, 2)}
	header := "\x00\x01\x02"
	socket := &hScriptedSocket{packets: []hScriptedPacket{{header, spoofed}, {header, client}, {header, spoofed}, {"data", client}}}
	conn, err := masks.WrapPacketConnServer(socket)
	require.NoError(t, err)
	buffer := make([]byte, 100)
	n, from, err := conn.ReadFrom(buffer)
	require.NoError(t, err)
	require.Equal(t, "data", string(buffer[:n]))
	require.Equal(t, client, from)
	require.Equal(t, []string{"\x03\x04"}, socket.sent)
	_, _, err = conn.ReadFrom(buffer)
	require.ErrorIs(t, err, net.ErrClosed, "the end of the socket is still told")
}
