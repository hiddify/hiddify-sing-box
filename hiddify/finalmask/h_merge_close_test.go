package finalmask

import (
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// Closing a connection whose other end takes nothing does not wait for the write that hangs, and ends whoever reads.
func TestH_FinalMaskMergeClosesUnderAWrite(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	conn := newMergeConn(near, 0, 1, time.Hour)
	written, read := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(written)
		conn.Write([]byte("nobody takes this"))
	}()
	go func() {
		defer close(read)
		conn.Read(make([]byte, 1))
	}()
	require.Eventually(t, func() bool {
		if held := !conn.(*mergeConn).mu.TryLock(); held {
			return true
		}
		conn.(*mergeConn).mu.Unlock()
		return false
	}, 5*time.Second, time.Millisecond)
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		conn.Close()
	}()
	for name, done := range map[string]chan struct{}{"close": closed, "read": read, "write": written} {
		select {
		case <-done:
		case <-time.After(closeFlushTime + 5*time.Second):
			t.Fatal(name, " hangs")
		}
	}
	require.Eventually(t, func() bool {
		_, err := far.Write([]byte("x"))
		return err == io.ErrClosedPipe
	}, 5*time.Second, time.Millisecond, "the connection is not closed")
}

// What is held when the connection is closed still goes to an end that is slow to take it.
func TestH_FinalMaskMergeCloseSendsWhatIsHeld(t *testing.T) {
	near, far := net.Pipe()
	defer far.Close()
	conn := newMergeConn(near, 0, 1024, time.Hour)
	conn.Write([]byte("held"))
	require.NoError(t, conn.Close())
	got, err := io.ReadAll(far)
	require.NoError(t, err)
	require.Equal(t, "held", string(got))
}
