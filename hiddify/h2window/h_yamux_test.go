package h2window

import (
	"bytes"
	"io"
	"testing"
	"time"

	"github.com/hashicorp/yamux"
	"github.com/stretchr/testify/require"
)

// yamuxPair is a client and a server that sends what serve writes on every stream, a round trip of 100 ms
// apart.
func yamuxPair(t *testing.T, serve func(io.WriteCloser)) (*yamux.Session, *YamuxConn) {
	near, far := delayed(t, 50*time.Millisecond)
	config := yamux.DefaultConfig()
	config.LogOutput = io.Discard
	server, err := yamux.Server(far, config)
	require.NoError(t, err)
	go func() {
		for {
			stream, err := server.Accept()
			if err != nil {
				return
			}
			go serve(stream)
		}
	}()
	conn := NewYamuxConn(near)
	require.NotNil(t, conn)
	config = yamux.DefaultConfig()
	config.LogOutput = io.Discard
	config.MaxStreamWindowSize = YamuxWindow
	client, err := yamux.Client(conn, config)
	require.NoError(t, err)
	t.Cleanup(func() { client.Close(); server.Close() })
	return client, conn
}

type yamuxReader struct {
	*yamux.Stream
	conn *YamuxConn
}

func (r yamuxReader) Read(p []byte) (int, error) {
	n, err := r.Stream.Read(p)
	if n > 0 {
		r.conn.Consumed(r.StreamID(), n)
	}
	return n, err
}

// yamux's own window of 256 KB carries 2.5 MB/s at this round trip: 20 MB would take 8 seconds.
func TestH_YamuxFastDownloadIsNotHeldBack(t *testing.T) {
	enabled(t)
	requireBudgetFree(t)
	want := pattern(20 << 20)
	client, conn := yamuxPair(t, func(w io.WriteCloser) {
		w.Write(want)
		w.Close()
	})
	stream, err := client.OpenStream()
	require.NoError(t, err)
	start := time.Now()
	got, err := io.ReadAll(yamuxReader{stream, conn})
	require.NoError(t, err)
	require.True(t, bytes.Equal(want, got))
	require.Less(t, time.Since(start), 4*time.Second)
	require.Zero(t, grown.Load(), "its window is given back")
	conn.streams.conn.access.Lock()
	defer conn.streams.conn.access.Unlock()
	require.Empty(t, conn.streams.conn.streams)
}

// What nobody reads stays small, and does not stop the others.
func TestH_YamuxUnreadStreamsHoldLittle(t *testing.T) {
	enabled(t)
	requireBudgetFree(t)
	sent := make(chan int, 32)
	client, conn := yamuxPair(t, func(w io.WriteCloser) {
		stream := w.(*yamux.Stream)
		stream.SetWriteDeadline(time.Now().Add(3 * time.Second))
		total := 0
		for b := make([]byte, 16<<10); ; {
			n, err := stream.Write(b)
			if total += n; err != nil {
				sent <- total
				return
			}
		}
	})
	for range 8 {
		_, err := client.OpenStream()
		require.NoError(t, err)
	}
	reading, err := client.OpenStream()
	require.NoError(t, err)
	_, err = io.CopyN(io.Discard, yamuxReader{reading, conn}, 10<<20)
	require.NoError(t, err)
	small := 0
	for range 9 { // one of them is what was read
		if <-sent <= startWindow+16<<10 {
			small++
		}
	}
	require.Equal(t, 8, small)
}
