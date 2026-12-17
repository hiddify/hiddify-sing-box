package finalmask

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestH_FinalMaskFakeTTLBuild(t *testing.T) {
	t.Parallel()
	_, err := Build(parseOptions(t, `{"tcp":[{"type":"fake-ttl","settings":{"sni":"allowed.test"}}]}`))
	require.NoError(t, err)
	_, err = Build(parseOptions(t, `{"tcp":[{"type":"fake-ttl","settings":{"packet":"AAEC","ttl":4}}]}`))
	require.NoError(t, err)
	_, err = Build(parseOptions(t, `{"tcp":[{"type":"fake-ttl","settings":{}}]}`))
	require.Error(t, err, "neither sni nor packet")
	_, err = Build(parseOptions(t, `{"tcp":[{"type":"fake-ttl","settings":{"sni":"a.test","packet":"AAEC"}}]}`))
	require.Error(t, err, "both sni and packet")
	_, err = Build(parseOptions(t, `{"tcp":[{"type":"fake-ttl","settings":{"sni":"a.test","ttl":300}}]}`))
	require.Error(t, err)
	_, err = Build(parseOptions(t, `{"udp":[{"type":"fake-ttl","settings":{"sni":"a.test"}}]}`))
	require.Error(t, err, "not a udp mask")
}

// The server reads only after the writes returned, so it reads the real bytes only because the
// fake's page was overwritten (see tlsspoof's TestH_FakeTTLServerReadsRealIPv4).
func TestH_FinalMaskFakeTTLServerReadsReal(t *testing.T) {
	masks, err := Build(parseOptions(t, `{"tcp":[{"type":"fake-ttl","settings":{"sni":"allowed.test","ttl":2}}]}`))
	require.NoError(t, err)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, _ := listener.Accept()
		accepted <- conn
	}()
	raw, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	server := <-accepted
	require.NotNil(t, server)
	defer server.Close()
	conn, err := wrapTCP(masks, raw)
	require.NoError(t, err)
	first := strings.Repeat("real first write. ", 60)
	_, err = conn.Write([]byte(first))
	require.NoError(t, err)
	_, err = conn.Write([]byte("second"))
	require.NoError(t, err)
	require.NoError(t, conn.Close())
	require.NoError(t, server.SetReadDeadline(time.Now().Add(3*time.Second)))
	data, err := io.ReadAll(server)
	require.NoError(t, err)
	require.Equal(t, first+"second", string(data))
}

// Not next to the socket, the mask fails the write instead of sending without the fake.
func TestH_FinalMaskFakeTTLNotSocket(t *testing.T) {
	t.Parallel()
	masks, err := Build(parseOptions(t, `{"tcp":[{"type":"fake-ttl","settings":{"sni":"allowed.test"}}]}`))
	require.NoError(t, err)
	client, server := net.Pipe()
	defer server.Close()
	go io.Copy(io.Discard, server)
	conn, err := wrapTCP(masks, client)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte("hello"))
	require.Error(t, err)
}
