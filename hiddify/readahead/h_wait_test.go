package readahead

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

func waitFor(t *testing.T, waiter N.ReadWaiter) ([]byte, error) {
	t.Helper()
	type result struct {
		data []byte
		err  error
	}
	got := make(chan result, 1)
	go func() {
		buffer, err := waiter.WaitReadBuffer()
		var data []byte
		if buffer != nil {
			data = bytes.Clone(buffer.Bytes())
			buffer.Release()
		}
		got <- result{data, err}
	}()
	select {
	case r := <-got:
		return r.data, r.err
	case <-time.After(3 * time.Second):
		t.Fatal("it waits with data at hand")
		return nil, nil
	}
}

// A short read leaves the rest of the chunk with the protocol's reader, and nothing on the socket.
func TestH_RestOfAChunkIsNotWaitedFor(t *testing.T) {
	client, server := tcpPair(t)
	payload := bytes.Repeat([]byte("abcd"), 1000)
	waiter := batched(t, client)
	conn := waiter.(net.Conn)
	for range 2 { // the second time after a wait that emptied everything
		if _, err := server.Write(frame(payload)); err != nil {
			t.Fatal(err)
		}
		short := make([]byte, 10)
		if _, err := io.ReadFull(conn, short); err != nil {
			t.Fatal(err)
		}
		rest, err := waitFor(t, waiter)
		if err != nil || !bytes.Equal(append(short, rest...), payload) {
			t.Fatalf("%d bytes, %v", len(rest), err)
		}
	}
}

// failingConn gives its data and the error in one read.
type failingConn struct {
	net.Conn
	reads [][]byte
	err   error
}

func (c *failingConn) Read(p []byte) (int, error) {
	n := copy(p, c.reads[0])
	c.reads = c.reads[1:]
	if len(c.reads) == 0 {
		return n, c.err
	}
	return n, nil
}

// An error that comes with the last data is told after it.
func TestH_ErrorWithTheData(t *testing.T) {
	broken := errors.New("broken")
	ahead := New(&failingConn{reads: [][]byte{frame([]byte("one")), frame([]byte("two"))}, err: broken})
	waiter := Batch(&chunkConn{Conn: ahead}, ahead, chunkWire, chunkPlain).(N.ReadWaiter)
	for _, want := range []string{"one", "two"} {
		if data, err := waitFor(t, waiter); err != nil || string(data) != want {
			t.Fatalf("%q, %v", data, err)
		}
	}
	if _, err := waitFor(t, waiter); !errors.Is(err, broken) {
		t.Fatalf("the error is lost: %v", err)
	}
}

// A connection that waits for its next data holds no buffer to gather it in.
func TestH_NoBufferWhileWaiting(t *testing.T) {
	client, server := tcpPair(t)
	waiter := batched(t, client)
	taken := make(chan struct{}, 2)
	waiter.InitializeReadWaiter(N.ReadWaitOptions{FrontHeadroom: 1})
	batch := waiter.(*batchConn)
	server.Write(frame([]byte("one")))
	if data, err := waitFor(t, waiter); err != nil || string(data) != "one" {
		t.Fatal(data, err)
	}
	if !batch.drained {
		t.Fatal("it does not know that nothing is left")
	}
	batch.Conn = &tellingConn{Conn: batch.Conn, read: taken}
	go func() {
		buffer, _ := waiter.WaitReadBuffer()
		(*buf.Buffer).Release(buffer)
	}()
	select {
	case <-taken:
		t.Fatal("the protocol reads, with a buffer, before there is data")
	case <-time.After(100 * time.Millisecond):
	}
	server.Write(frame([]byte("two")))
	select {
	case <-taken:
	case <-time.After(3 * time.Second):
		t.Fatal("the data is not read")
	}
}

type tellingConn struct {
	net.Conn
	read chan struct{}
}

func (c *tellingConn) Read(p []byte) (int, error) {
	select {
	case c.read <- struct{}{}:
	default:
	}
	return c.Conn.Read(p)
}
