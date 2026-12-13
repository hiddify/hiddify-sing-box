package finalmask

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

// the mask the dialer's tls_fragment becomes (see withTLSFragment in common/dialer)
const tlsFragmentMask = `{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","length":"1-10","delay":"1"}}]}`

func plainDial(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, destination.String())
}

// clientHello is a TLS handshake record the fragment mask cuts.
func clientHello() []byte {
	payload := make([]byte, 100)
	for i := range payload {
		payload[i] = byte(i)
	}
	return append([]byte{22, 3, 1, 0, byte(len(payload))}, payload...)
}

// TestH_TCPMaskHalfClose: the router half-closes the destination when the client's upload ends
// (route/conn.go finishConnectionCopy). Through a fragment mask it must find CloseWrite, and the
// server's answer, sent after it read EOF, must still arrive.
func TestH_TCPMaskHalfClose(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	request := clientHello()
	serverGot := make(chan []byte, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			serverGot <- nil
			return
		}
		defer conn.Close()
		got, _ := io.ReadAll(conn) // returns on the client's FIN
		serverGot <- got
		_, _ = conn.Write([]byte("answer after EOF"))
	}()

	masks, err := Build(parseOptions(t, tlsFragmentMask))
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := masks.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(listener.Addr().String()), plainDial, nil)
	require.NoError(t, err)
	defer conn.Close()
	require.NoError(t, conn.SetDeadline(time.Now().Add(10*time.Second)))

	_, err = conn.Write(request)
	require.NoError(t, err)
	writeCloser, isWriteCloser := N.UnwrapWriter(conn).(N.WriteCloser)
	require.True(t, isWriteCloser, "the router finds no CloseWrite and closes the whole connection")
	require.NoError(t, writeCloser.CloseWrite())

	// the server read the whole ClientHello, cut into records, and then EOF
	require.Greater(t, len(<-serverGot), len(request))
	answer, err := io.ReadAll(conn)
	require.NoError(t, err)
	require.Equal(t, "answer after EOF", string(answer))
}

// earlySocket stands for a TCP Fast Open socket: it connects on its first write, which may be empty.
type earlySocket struct {
	net.Conn
	opened atomic.Bool
	access sync.Mutex
	writes [][]byte
}

func (c *earlySocket) NeedHandshake() bool {
	return !c.opened.Load()
}

func (c *earlySocket) Write(b []byte) (int, error) {
	c.access.Lock()
	defer c.access.Unlock()
	c.opened.Store(true)
	c.writes = append(c.writes, append([]byte(nil), b...))
	return len(b), nil
}

// TestH_TCPMaskFastOpen: the router opens a TCP Fast Open destination that still needs its
// handshake with an empty write (route/conn.go kickWriteHandshake). Through a fragment mask it must
// see that the socket needs it, the empty write must reach the socket, and the ClientHello written
// next must still be cut.
func TestH_TCPMaskFastOpen(t *testing.T) {
	left, right := net.Pipe()
	defer left.Close()
	defer right.Close()
	socket := &earlySocket{Conn: left}
	dial := func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		return socket, nil
	}
	masks, err := Build(parseOptions(t, tlsFragmentMask))
	require.NoError(t, err)
	conn, err := masks.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("127.0.0.1:443"), dial, nil)
	require.NoError(t, err)

	require.True(t, N.NeedHandshakeForWrite(conn), "the router never opens the socket")
	_, err = conn.Write(nil)
	require.NoError(t, err)
	require.True(t, socket.opened.Load())
	require.False(t, N.NeedHandshakeForWrite(conn))

	_, err = conn.Write(clientHello())
	require.NoError(t, err)
	socket.access.Lock()
	defer socket.access.Unlock()
	require.Empty(t, socket.writes[0])
	require.Greater(t, len(socket.writes), 2, "the ClientHello after the empty write went out uncut")
	require.Equal(t, byte(22), socket.writes[1][0])
	require.LessOrEqual(t, len(socket.writes[1]), 5+10)
}
