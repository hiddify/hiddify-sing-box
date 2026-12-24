package multiplex

import (
	"net"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"
)

type hCountConn struct {
	net.Conn
	writes atomic.Int32
}

func (c *hCountConn) Write(p []byte) (int, error) {
	c.writes.Add(1)
	return c.Conn.Write(p)
}

func TestH_SmallFrameIsOneWrite(t *testing.T) {
	client, server := net.Pipe()
	t.Cleanup(func() { client.Close(); server.Close() })
	go func() {
		b := make([]byte, 4096)
		for {
			if _, err := server.Read(b); err != nil {
				return
			}
		}
	}()
	conn := &hCountConn{Conn: client}
	session, err := NewClientSession(conn)
	require.NoError(t, err)
	t.Cleanup(func() { session.Close() })
	require.NoError(t, session.sendFrame(frameData, 1, []byte("hello")))
	require.EqualValues(t, 1, conn.writes.Load())
}
