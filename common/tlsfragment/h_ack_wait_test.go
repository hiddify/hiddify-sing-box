package tf

import (
	"context"
	"net"
	"testing"
	"time"

	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing/common/control"

	"github.com/stretchr/testify/require"
)

// hNoAck is a path that drops what follows the TCP handshake: the wait for the acknowledgement has
// no end of its own and holds the socket, as writeAndWaitAck does.
func hNoAck(t *testing.T) *Conn {
	sendFragment = func(ctx context.Context, conn *net.TCPConn, payload []byte, fallbackDelay time.Duration) error {
		if _, err := conn.Write(payload); err != nil {
			return err
		}
		return control.Conn(conn, func(fd uintptr) error {
			<-ctx.Done()
			return ctx.Err()
		})
	}
	t.Cleanup(func() { sendFragment = writeAndWaitAck })
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	tcpConn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)
	conn, err := NewConn(tcpConn, context.Background(), C.TLSFragmentSegment, time.Millisecond)
	require.NoError(t, err)
	return conn
}

// A close ends the wait for the acknowledgement of a fragment, and returns.
func TestH_CloseEndsAckWait(t *testing.T) {
	conn := hNoAck(t)
	written := make(chan error, 1)
	go func() {
		_, err := conn.writeSegments([]byte("client hello"), 6)
		written <- err
	}()
	time.Sleep(50 * time.Millisecond)
	closed := make(chan error, 1)
	go func() { closed <- conn.Close() }()
	for _, result := range []chan error{closed, written} {
		select {
		case <-result:
		case <-time.After(3 * time.Second):
			t.Fatal("still waits for the acknowledgement")
		}
	}
	_, err := conn.writeSegments([]byte("client hello"), 6)
	require.ErrorIs(t, err, net.ErrClosed)
}

// Without an acknowledgement the rest goes out after the limit.
func TestH_AckWaitLimit(t *testing.T) {
	limit := ackWaitLimit
	ackWaitLimit = 200 * time.Millisecond
	defer func() { ackWaitLimit = limit }()
	conn := hNoAck(t)
	defer conn.Close()
	start := time.Now()
	n, err := conn.writeSegments([]byte("client hello"), 6)
	require.NoError(t, err)
	require.Equal(t, 12, n)
	require.GreaterOrEqual(t, time.Since(start), ackWaitLimit)
}
