package h2window

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func enabled(t *testing.T) {
	before := Enabled
	Enabled = true
	t.Cleanup(func() { Enabled = before })
}

// A stream of another protocol follows the same rules: its window grows while it is read, stays small when
// it is not, and everything is given back at the end.
func TestH_Streams(t *testing.T) {
	enabled(t)
	requireBudgetFree(t)
	streams, first := NewStreams(8 << 20)
	require.EqualValues(t, startWindow, first)
	allowed := map[uint32]int64{1: first, 2: first}
	sent := map[uint32]int64{}
	send := func(id uint32, n int64) int64 {
		if n = min(n, allowed[id]-sent[id]); n > 0 {
			sent[id] += n
			streams.Received(id, n)
		}
		return n
	}
	send(2, 1<<30) // nobody reads it
	for sent[1] < 40<<20 {
		n := send(1, 16<<10)
		require.Positive(t, n, "the stream stands still")
		streams.conn.streams[1].useful = 1 << 30 // the line carries any speed
		streams.conn.streams[1].paceStart = time.Now()
		allowed[1] += streams.Read(1, n, 100*time.Millisecond)
	}
	require.Greater(t, allowed[1]-sent[1], int64(4<<20))
	require.LessOrEqual(t, allowed[1]-sent[1], int64(8<<20), "never more than the protocol's own window")
	require.Zero(t, send(2, 1), "a stream nobody reads gets no more")
	require.Positive(t, grown.Load())
	streams.Done(1)
	require.Zero(t, grown.Load())
	streams.Close()
	streams.Received(3, 1000)
	require.Zero(t, streams.Read(3, 1000, 0))
	require.Empty(t, streams.conn.streams)
}

// A window of any size goes on: the grants are never kept back until the sender has none left.
func TestH_StreamsWithSmallWindow(t *testing.T) {
	enabled(t)
	requireBudgetFree(t)
	streams, first := NewStreams(16 << 10)
	defer streams.Close()
	require.EqualValues(t, 16<<10, first)
	window := first
	for range 100 {
		require.Positive(t, window)
		n := window
		streams.Received(1, n)
		window += streams.Read(1, n, 0) - n
	}
}

func TestH_StreamsInParallel(t *testing.T) {
	enabled(t)
	requireBudgetFree(t)
	streams, _ := NewStreams(8 << 20)
	var group sync.WaitGroup
	for id := range uint32(16) {
		group.Go(func() {
			for i := range 2000 {
				streams.Received(id, 16<<10)
				streams.Read(id, 16<<10, time.Millisecond)
				if i%100 == 99 {
					streams.Done(id)
				}
			}
		})
	}
	time.AfterFunc(5*time.Millisecond, streams.Close)
	group.Wait()
	streams.Close()
	require.Zero(t, grown.Load())
	require.Zero(t, probing)
	require.Empty(t, streams.conn.streams)
}

// Extra takes from the same pool, never more than half of it, and Close gives it back once.
func TestH_StreamsExtra(t *testing.T) {
	enabled(t)
	requireBudgetFree(t)
	streams, _ := NewStreams(8 << 20)
	before := pool.Used()
	taken := 0
	for streams.Extra(1<<20) && taken < 100 {
		taken++
	}
	require.Positive(t, taken)
	require.LessOrEqual(t, pool.Used(), pool.Lasting()/2)
	require.True(t, streams.Extra(-1<<20))
	streams.Close()
	streams.Close()
	require.False(t, streams.Extra(-1<<20))
	require.Equal(t, before, pool.Used())
}

// A stream of which no more comes grows no more, and counts for what waits of it until that is read.
func TestH_StreamsLast(t *testing.T) {
	enabled(t)
	requireBudgetFree(t)
	streams, first := NewStreams(8 << 20)
	defer streams.Close()
	streams.Received(1, 3<<20)
	s := streams.conn.streams[1]
	streams.conn.setWindow(s, 4<<20)
	streams.Last(1)
	require.EqualValues(t, 3<<20-first, grown.Load())
	for range 10 {
		require.Zero(t, streams.Read(1, 256<<10, time.Millisecond))
	}
	require.EqualValues(t, 512<<10, s.unread.Load())
	require.EqualValues(t, 512<<10-first, grown.Load())
	streams.Done(1)
	require.Zero(t, grown.Load())

	streams.Received(2, 6<<20) // allowed at first
	streams.Last(2)
	debt, _ := streams.Debt()
	require.EqualValues(t, 6<<20-first, debt)
}

// The windows of a TCP stack share the memory too: many that only began to read get little, and one that goes
// on reading what it asks for.
func TestH_Room(t *testing.T) {
	enabled(t)
	requireBudgetFree(t)
	const first = 64 << 10
	rooms := make([]*Streams, 25)
	var all int64
	for i := range rooms {
		rooms[i] = NewRoom(first, 4<<20, func() int64 { return 0 })
		window := int64(first)
		for read := int64(0); read < 4<<20; read += window {
			window = rooms[i].Grow(read, window, window*2)
		}
		all += window
	}
	require.LessOrEqual(t, all, 25*first+testBudget/probingShare)
	reading := NewRoom(first, 4<<20, func() int64 { return 0 })
	window := int64(first)
	for read := int64(0); read < 40<<20; read += window {
		window = reading.Grow(read, window, window*2)
	}
	require.EqualValues(t, 4<<20, window)
	for _, room := range append(rooms, reading) {
		room.Close()
	}
	require.EqualValues(t, first, reading.Grow(1<<30, first, 4<<20))
	require.Zero(t, grown.Load())
	require.Zero(t, probing)
}

// Data that waits for some before it that was lost does not make the window smaller, an app that is slow does.
func TestH_StreamsWithLoss(t *testing.T) {
	enabled(t)
	requireBudgetFree(t)
	streams, _ := NewStreams(8 << 20)
	defer streams.Close()
	conn := streams.conn
	streams.Received(1, 1)
	streams.Read(1, 1, 100*time.Millisecond)
	s := conn.streams[1]
	conn.setWindow(s, 4<<20)
	s.useful = 1 << 30
	now := time.Now()
	conn.arrived(s, 3<<20, now) // all behind a gap that was filled now
	for range 12 {
		conn.update(s, 256<<10, now)
	}
	require.GreaterOrEqual(t, s.window, int64(4<<20))
	for range 20 {
		now = now.Add(100 * time.Millisecond)
		s.unread.Store(3 << 20)
		conn.update(s, 256<<10, now)
	}
	require.Less(t, s.window, int64(1<<20))
}

// A connection of a tunnel leaves the budget only while it carries nothing and nothing of it waits.
func TestH_RoomIsIdleOnlyWhenEmpty(t *testing.T) {
	enabled(t)
	requireBudgetFree(t)
	const first = 64 << 10
	fast := func(waits func() int64) *Streams {
		room := NewRoom(first, 4<<20, waits)
		t.Cleanup(room.Close)
		window := int64(first)
		for read := int64(0); read < 40<<20; read += window {
			window = room.Grow(read, window, min(window*2, 4<<20))
		}
		require.EqualValues(t, 4<<20, window)
		return room
	}
	paused := fast(func() int64 { return 4 << 20 })
	atMost := fast(func() int64 { return 0 }) // it reads on, with a window that can not grow
	empty := fast(func() int64 { return 0 })
	long := time.Now().Add(-2 * idleAfter).UnixNano()
	for _, room := range []*Streams{paused, atMost, empty} {
		room.conn.streams[roomStream].lastUsed.Store(long)
	}
	atMost.Arrived(useStep)
	other := fast(func() int64 { return 0 }) // needs the share of one of them
	require.False(t, paused.conn.streams[roomStream].idle.Load())
	require.False(t, atMost.conn.streams[roomStream].idle.Load())
	require.True(t, empty.conn.streams[roomStream].idle.Load())
	before := grown.Load()
	empty.Arrived(useStep)
	require.EqualValues(t, before+4<<20-first, grown.Load(), "it carries data again")
	other.Close()
}
