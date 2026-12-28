package recvqueue

import (
	"bytes"
	"io"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/require"
)

func hFill(q *Queue, size int) {
	for ; size > 0; size -= 64 << 10 {
		q.Push(make([]byte, 64<<10), true)
	}
}

func TestH_ReadsInOrderThenEnds(t *testing.T) {
	q := NewGroup().NewQueue(nil)
	q.Push([]byte("hello "), true)
	q.Push([]byte("world"), true)
	q.End(io.EOF)
	q.Push([]byte("late"), true)
	got, err := io.ReadAll(q)
	require.NoError(t, err)
	require.Equal(t, "hello world", string(got))
	require.Zero(t, q.group.total)
	require.Empty(t, q.group.unread)
}

func TestH_ReadDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := NewGroup().NewQueue(nil)
		buffer := make([]byte, 8)
		start := time.Now()
		q.SetReadDeadline(start.Add(time.Second))
		_, err := q.Read(buffer)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		require.Equal(t, time.Second, time.Since(start))

		q.Push([]byte("kept"), true)
		_, err = q.Read(buffer)
		require.ErrorIs(t, err, os.ErrDeadlineExceeded)
		q.SetReadDeadline(time.Time{})
		n, err := q.Read(buffer)
		require.NoError(t, err)
		require.Equal(t, "kept", string(buffer[:n]))
	})
}

// A reader that is slow, and reads, gets everything however much it is behind.
func TestH_SlowReaderGetsEverything(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := NewGroup().NewQueue(func() { t.Error("ended") })
		data := bytes.Repeat([]byte("0123456789abcdef"), 1<<20)
		go func() {
			for rest := data; len(rest) > 0; rest = rest[64<<10:] {
				q.Push(rest[:64<<10], true)
			}
			q.End(io.EOF)
		}()
		var got []byte
		buffer := make([]byte, 1<<20)
		for {
			time.Sleep(StallTimeout - time.Second)
			n, err := q.Read(buffer)
			got = append(got, buffer[:n]...)
			if err == io.EOF {
				break
			}
			require.NoError(t, err)
		}
		require.True(t, bytes.Equal(data, got))
	})
}

// A reader that stopped holds the tunnel up for a moment, once, and then its connection ends.
func TestH_StalledReaderIsEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		group := NewGroup()
		overflow := make(chan struct{})
		stalled, other := group.NewQueue(func() { close(overflow) }), group.NewQueue(nil)
		start := time.Now()
		hFill(stalled, 2*MaxQueue)
		<-overflow
		require.LessOrEqual(t, time.Since(start), StallTimeout)
		other.Push([]byte("hello"), true)
		n, err := other.Read(make([]byte, 8))
		require.NoError(t, err)
		require.Equal(t, 5, n)
		_, err = stalled.Read(make([]byte, 8))
		require.ErrorIs(t, err, ErrOverflow)
		require.Zero(t, group.total)
	})
}

// All the connections together stay below the limit of the tunnel, and only the ones that are
// behind are ended for it.
func TestH_TotalIsBounded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		group := NewGroup()
		small := group.NewQueue(func() { t.Error("a small queue was ended") })
		small.Push([]byte("hello"), true)
		var ended atomic.Int32
		for range 10 {
			q := group.NewQueue(func() { ended.Add(1) })
			hFill(q, 2<<20)
			require.LessOrEqual(t, group.total, MaxTotal)
		}
		synctest.Wait()
		require.EqualValues(t, 7, ended.Load()) // three of them fit
	})
}

// A tunnel that cannot be held back ends the connection at once.
func TestH_WithoutWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		var ended atomic.Int32
		q := NewGroup().NewQueue(func() { ended.Add(1) })
		for range 2 * MaxQueue / (64 << 10) {
			q.Push(make([]byte, 64<<10), false)
		}
		synctest.Wait()
		require.Zero(t, time.Since(start))
		require.EqualValues(t, 1, ended.Load())
	})
}

// Ending a queue, as a closed tunnel does, ends the wait for its reader.
func TestH_EndWakesPush(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q := NewGroup().NewQueue(nil)
		time.AfterFunc(time.Second, func() { q.End(io.ErrClosedPipe) })
		start := time.Now()
		hFill(q, 2*MaxQueue)
		require.Equal(t, time.Second, time.Since(start))
	})
}

func TestH_TinyChunksCount(t *testing.T) {
	q := NewGroup().NewQueue(func() {})
	n := 0
	for ; !q.ended; n++ {
		q.Push([]byte{1}, false)
	}
	require.LessOrEqual(t, n, MaxQueue/chunkCost+1)
}

// A pause before the tunnel had to wait does not count: a player that read nothing for a while, and goes on just as
// its queue is full, keeps its connection.
func TestH_PauseBeforeTheQueueIsFull(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		queue := NewGroup().NewQueue(func() { t.Error("ended") })
		for range MaxQueue / (1 << 20) {
			queue.Push(make([]byte, 1<<20-chunkCost), true)
		}
		time.Sleep(2 * StallTimeout)
		go func() {
			time.Sleep(StallTimeout / 2)
			_, _ = queue.Read(make([]byte, 1<<20))
		}()
		queue.Push([]byte("next"), true)
	})
}
