package multiplex

import (
	"io"
	"net"
	"os"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/transport/internal/recvqueue"

	"github.com/stretchr/testify/require"
)

func hSessions(t *testing.T) (client *Session, server *Session) {
	clientConn, serverConn := net.Pipe()
	client, err := NewClientSession(clientConn)
	require.NoError(t, err)
	server, err = NewServerSession(serverConn)
	require.NoError(t, err)
	t.Cleanup(func() { client.Close(); server.Close() })
	return
}

func hStream(t *testing.T, client *Session, server *Session) (near net.Conn, far net.Conn) {
	near, err := client.OpenStream(nil)
	require.NoError(t, err)
	far, _, err = server.AcceptStream()
	require.NoError(t, err)
	return
}

// An app that stops reading (a paused download) stopped every other connection of the session for as
// long as it did not read. Now its own connection ends, and the others go on.
func TestH_StalledStreamDoesNotStopTheOthers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := hSessions(t)
		paused, download := hStream(t, client, server)
		near, far := hStream(t, client, server)
		sent := make(chan error, 1)
		go func() {
			_, err := download.Write(make([]byte, 2*recvqueue.MaxQueue))
			for err == nil { // the reset comes while it writes, or a moment later
				_, err = download.Write([]byte{0})
				time.Sleep(time.Millisecond)
			}
			sent <- err
		}()
		start := time.Now()
		time.Sleep(time.Second)
		go far.Write([]byte("hello"))
		reply := make([]byte, 5)
		_, err := io.ReadFull(near, reply)
		require.NoError(t, err)
		require.LessOrEqual(t, time.Since(start), recvqueue.StallTimeout)
		require.ErrorContains(t, <-sent, errMuxReceiveQueueFull.Error(), "the peer was not told")
		_, err = paused.Read(reply)
		require.ErrorIs(t, err, recvqueue.ErrOverflow)
		require.False(t, client.IsClosed())
		client.Close()
		server.Close()
	})
}

// A read deadline ends a read of a silent peer; it was ignored, so the read never ended.
func TestH_StreamReadDeadline(t *testing.T) {
	client, server := hSessions(t)
	near, far := hStream(t, client, server)
	done := make(chan error, 1)
	go func() {
		near.SetDeadline(time.Now().Add(50 * time.Millisecond))
		_, err := near.Read(make([]byte, 1))
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
	case <-time.After(5 * time.Second):
		t.Fatal("the read did not end")
	}
	// the stream goes on after it
	near.SetDeadline(time.Time{})
	go far.Write([]byte("x"))
	_, err := near.Read(make([]byte, 1))
	require.NoError(t, err)
}
