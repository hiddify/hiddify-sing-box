package readahead

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/sagernet/sing/common/buf"
	N "github.com/sagernet/sing/common/network"
)

// wholeConn reads chunks as VMess does: one that does not fit in the buffer is an error.
type wholeConn struct{ chunkConn }

func (c *wholeConn) ReadBuffer(buffer *buf.Buffer) error {
	header := make([]byte, 18)
	if _, err := io.ReadFull(c.Conn, header); err != nil {
		return err
	}
	size := int(binary.BigEndian.Uint16(header)) + 16
	if size > buffer.FreeLen() {
		return io.ErrShortBuffer
	}
	if _, err := buffer.ReadFullFrom(c.Conn, size); err != nil {
		return err
	}
	buffer.Truncate(size - 16)
	return nil
}

// A chunk larger than the protocol allows was read before, as each one got a buffer of its own. It is still, also the
// ones that follow it.
func TestH_WholeTakesLargeChunks(t *testing.T) {
	client, server := tcpPair(t)
	var stream, plain []byte
	for i := range 40 {
		size := 8000
		if i == 0 || i%7 == 3 {
			size = 60000
		}
		payload := bytes.Repeat([]byte{byte(i)}, size)
		plain = append(plain, payload...)
		stream = append(stream, frame(payload)...)
	}
	go func() {
		server.Write(stream)
		server.Close()
	}()
	time.Sleep(50 * time.Millisecond)
	ahead := New(client)
	waiter := BatchWhole(&wholeConn{chunkConn{Conn: ahead}}, ahead, 18+16384+16, 16384+16).(N.ReadWaiter)
	waiter.InitializeReadWaiter(N.ReadWaitOptions{})
	var got []byte
	for {
		buffer, err := waiter.WaitReadBuffer()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, buffer.Bytes()...)
		buffer.Release()
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("%d of %d bytes", len(got), len(plain))
	}
}
