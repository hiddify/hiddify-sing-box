package h2window

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hiddify/dynbuf"

	"github.com/stretchr/testify/require"
	"golang.org/x/net/http2"
)

// delayed is a link that brings what is written on one end to the other after delay.
func delayed(t *testing.T, delay time.Duration) (client, server net.Conn) {
	c1, c2 := net.Pipe()
	s1, s2 := net.Pipe()
	pump := func(dst io.WriteCloser, src io.Reader) {
		type chunk struct {
			data []byte
			at   time.Time
		}
		queue := make(chan chunk, 1<<16)
		go func() {
			defer close(queue)
			for {
				buffer := make([]byte, 32<<10)
				n, err := src.Read(buffer)
				if n > 0 {
					queue <- chunk{buffer[:n], time.Now().Add(delay)}
				}
				if err != nil {
					return
				}
			}
		}()
		defer dst.Close()
		for c := range queue {
			time.Sleep(time.Until(c.at))
			if _, err := dst.Write(c.data); err != nil {
				for range queue {
				}
				return
			}
		}
	}
	go pump(s1, c2)
	go pump(c2, s1)
	t.Cleanup(func() { c1.Close(); s2.Close() })
	return c1, s2
}

func pattern(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(i * 7 / 3)
	}
	return out
}

// open starts a server that sends "size" bytes, and gives a client to it; sent counts what the
// server got rid of.
func open(t *testing.T, delay time.Duration, wrap func(net.Conn) net.Conn) (get func(size int) io.ReadCloser, sent *atomic.Int64) {
	sent = new(atomic.Int64)
	client, server := delayed(t, delay)
	go (&http2.Server{}).ServeConn(server, &http2.ServeConnOpts{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		size, _ := strconv.Atoi(r.URL.Query().Get("size"))
		data := pattern(size)
		for len(data) > 0 {
			n, err := w.Write(data[:min(16<<10, len(data))])
			if err != nil {
				return
			}
			sent.Add(int64(n))
			data = data[n:]
		}
	})})
	transport := &http2.Transport{DialTLSContext: func(context.Context, string, string, *tls.Config) (net.Conn, error) {
		return wrap(client), nil
	}}
	t.Cleanup(transport.CloseIdleConnections)
	return func(size int) io.ReadCloser {
		response, err := transport.RoundTrip(must(http.NewRequest("GET", "https://a/?size="+strconv.Itoa(size), nil)))
		require.NoError(t, err)
		return response.Body
	}, sent
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func managed(c net.Conn) net.Conn { return newConn(c, startWindow, pressureWindow) }

func requireBudgetFree(t *testing.T) {
	require.Eventually(t, func() bool { return grown.Load() == 0 }, 5*time.Second, 10*time.Millisecond)
}

// testBudget is what windows may grow by in the tests, on any machine: seven eighths of a pool of 16 MB.
const testBudget = int64(14 << 20)

func init() {
	pool = dynbuf.NewPool(func() (uint64, bool) { return uint64(32<<20 - pool.Used()), true })
	pool.Check()
}

// Uploads take from the same memory: the windows leave them their part, and give way when they need more.
func TestH_BudgetIsSharedWithUploads(t *testing.T) {
	requireBudgetFree(t)
	require.Equal(t, testBudget, growthBudget())
	defer func() { pool.Add(-pool.Used()) }()
	pool.Add(2 << 20)
	require.Equal(t, testBudget, growthBudget(), "their eighth")
	pool.Add(8 << 20)
	require.EqualValues(t, 6<<20, growthBudget())
}

// On a router every kind of connection starts with half, and where the memory is taken a window grows only
// for an app that keeps reading.
func TestH_SmallPool(t *testing.T) {
	requireBudgetFree(t)
	enabled, before := Enabled, pool
	defer func() { Enabled, pool = enabled, before }()
	Enabled = true
	pool = dynbuf.NewPool(nil)
	pool.SetLimit(26<<20, func() (uint64, uint64) { return 26 << 20, 26 << 20 })
	require.EqualValues(t, startWindow/2, NewConn(nil).(*Conn).start)
	c := NewLazyConn(nil)
	require.EqualValues(t, startWindow/2, c.start)
	require.EqualValues(t, startWindow, NewReportedConn(nil).start, "grpc-go's messages need it")

	c.clientWindow = 6 << 20
	now := time.Now()
	s := &stream{window: c.start, roundStart: now, paceStart: now}
	defer c.setWindow(s, 0)
	addGrown(pool.Room()) // others have it all
	defer addGrown(-pool.Room())
	read := func(n int64) {
		for ; n > 0; n -= c.start / 2 {
			s.round = s.window
			c.update(s, c.start/2, now)
		}
	}
	read(provenAfter - 1<<20)
	require.Equal(t, c.start, s.window)
	c.setWindow(s, 3*startWindow/4) // where a shrink may leave it
	read(2 << 20)
	require.EqualValues(t, startWindow, s.window, "one that is read has the ordinary window all the same")
}

// An app that reads nothing takes 4 MB all the same, into the buffers of its socket. Many of them do not
// get the memory that those who go on reading need.
func TestH_PausedAppsLeaveTheBudget(t *testing.T) {
	requireBudgetFree(t)
	conn := newConn(memoryConn{}, startWindow, pressureWindow)
	conn.clientWindow = 4 << 20
	now := time.Now()
	read := func(id uint32, n int) int64 {
		conn.sent(frameHeaders, id)
		s := conn.streams[id]
		s.useful, s.paceStart = 1<<30, now // the line carries any speed
		for ; n > 0; n -= 16 << 10 {
			s.roundStart = time.Now() // received has the real clock: a round lasts microseconds
			conn.received(16<<10, frameData, 0, id)
			conn.update(s, 16<<10, now)
		}
		return s.window
	}
	require.EqualValues(t, 2<<20, read(1, 4<<20), "alone it grows at once")
	for id := uint32(3); id < 41; id += 2 {
		read(id, 4<<20)
	}
	require.LessOrEqual(t, grown.Load(), testBudget/probingShare)
	require.Equal(t, grown.Load(), probing)
	require.EqualValues(t, 4<<20, read(41, 20<<20))
	require.Less(t, probing, grown.Load(), "it has shown that it reads")
	conn.end()
	require.Zero(t, grown.Load())
	require.Zero(t, probing)
}

// On a crowded line a stream waits for its turn, which says what the line carries. When nobody gets
// anything it is the server that has nothing to send.
func TestH_WaitingForOthersIsMeasured(t *testing.T) {
	for _, crowded := range []bool{true, false} {
		conn := newConn(memoryConn{}, startWindow, pressureWindow)
		conn.clientWindow = 4 << 20
		conn.sent(frameHeaders, 1)
		conn.sent(frameHeaders, 3)
		s := conn.streams[1]
		for range 2 {
			conn.received(16<<10, frameData, 0, 1)
			conn.update(s, 16<<10, time.Now())
			time.Sleep(paceTime + 50*time.Millisecond)
			if crowded {
				for range startWindow >> 14 {
					conn.received(16<<10, frameData, 0, 3)
				}
			}
		}
		conn.received(16<<10, frameData, 0, 1)
		conn.update(s, 16<<10, time.Now())
		if crowded {
			require.EqualValues(t, startWindow, s.useful, "slow, but no less than it started with")
		} else {
			require.Zero(t, s.useful)
		}
		conn.end()
	}
}

// A download that has all the window it needs shows that it reads all the same: its part is for new ones.
func TestH_LargeEnoughIsProvenToo(t *testing.T) {
	requireBudgetFree(t)
	conn := newConn(memoryConn{}, startWindow, pressureWindow)
	defer conn.end()
	conn.clientWindow = 1 << 20
	now := time.Now()
	read := func(id uint32, n int) *stream {
		s := conn.streams[id]
		s.useful, s.paceStart = 1<<30, now
		for ; n > 0; n -= 16 << 10 {
			s.roundStart = time.Now() // received has the real clock: a round lasts microseconds
			conn.received(16<<10, frameData, 0, id)
			conn.update(s, 16<<10, now)
		}
		return s
	}
	for id := uint32(1); id < 9; id += 2 { // four fill the part for unproven ones
		conn.sent(frameHeaders, id)
		read(id, 4<<20)
	}
	require.Greater(t, probing, testBudget/probingShare/2)
	for id := uint32(1); id < 9; id += 2 {
		read(id, 3<<20)
	}
	require.Zero(t, probing)
	conn.sent(frameHeaders, 11)
	require.EqualValues(t, 1<<20, read(11, 4<<20).window)
}

// After a time of short memory a window gets back to its first size, also when the budget is taken.
func TestH_BackToTheFirstWindow(t *testing.T) {
	requireBudgetFree(t)
	conn := newConn(memoryConn{}, startWindow, pressureWindow)
	defer conn.end()
	conn.clientWindow = 4 << 20
	conn.sent(frameHeaders, 1)
	s := conn.streams[1]
	conn.setWindow(s, pressureWindow)
	budgetAccess.Lock()
	probing += testBudget
	budgetAccess.Unlock()
	addGrown(testBudget)
	defer func() { probing -= testBudget; addGrown(-testBudget) }()
	now := time.Now()
	s.paceStart = now
	for range 20 {
		s.round, s.roundStart = s.window, now
		conn.update(s, 32<<10, now)
	}
	require.EqualValues(t, startWindow, s.window)
}

type addrConn struct {
	memoryConn
	addr string
}

func (c addrConn) RemoteAddr() net.Addr { return must(net.ResolveTCPAddr("tcp", c.addr)) }

func TestH_RoundTrip(t *testing.T) {
	conn := addrConn{addr: "192.0.2.1:443"}
	ms := func(n int) time.Duration { return time.Duration(n) * time.Millisecond }
	require.Equal(t, ms(50), leastRTT(conn, ms(50), true))
	require.Equal(t, ms(50), leastRTT(conn, ms(900), false), "it waited behind other data")
	require.Equal(t, ms(300), leastRTT(conn, ms(300), true), "another network")
	require.Equal(t, ms(300), leastRTT(conn, ms(900), false))
	require.Equal(t, ms(900), leastRTT(addrConn{addr: "192.0.2.2:443"}, ms(900), false))
}

// What nobody reads stays with the server.
func TestH_UnreadStreamsHoldLittle(t *testing.T) {
	get, sent := open(t, 0, managed)
	const streams = 20
	for range streams {
		defer get(8 << 20).Close()
	}
	time.Sleep(time.Second)
	// the server counts a buffer of its own for each stream as sent
	require.LessOrEqual(t, sent.Load(), int64(streams*(startWindow+32<<10)))
	require.Zero(t, grown.Load())
}

// At 100 ms of round trip a fixed 256 KB carries 20 Mbit/s: the window has to grow.
func TestH_FastDownloadIsNotHeldBack(t *testing.T) {
	get, _ := open(t, 50*time.Millisecond, managed)
	const size = 64 << 20
	start := time.Now()
	body := get(size)
	got, err := io.ReadAll(body)
	require.NoError(t, err)
	require.True(t, bytes.Equal(pattern(size), got))
	speed := float64(size) * 8 / 1e6 / time.Since(start).Seconds()
	t.Logf("%.0f Mbit/s", speed)
	// 200 here; the race detector alone holds it to 80, with or without the package
	require.Greater(t, speed, 35.0)
	requireBudgetFree(t)
}

// A stream that was fast and then is read slowly gets its window back to the smallest.
func TestH_WindowShrinksForSlowReader(t *testing.T) {
	var conn *Conn
	get, _ := open(t, 10*time.Millisecond, func(c net.Conn) net.Conn { conn = newConn(c, startWindow, pressureWindow); return conn })
	body := get(256 << 20)
	defer body.Close()
	window := func() int64 {
		conn.access.Lock()
		defer conn.access.Unlock()
		return conn.streams[1].window
	}
	// not at one moment only: the window also shrinks when the test itself falls behind
	for read := 0; window() <= 1<<20; read++ {
		require.Less(t, read, 192, "the window never grew")
		_, err := io.CopyN(io.Discard, body, 1<<20)
		require.NoError(t, err)
	}
	buffer := make([]byte, 64<<10)
	for deadline := time.Now().Add(20 * time.Second); window() > startWindow && time.Now().Before(deadline); {
		time.Sleep(15 * time.Millisecond)
		_, err := io.ReadFull(body, buffer)
		require.NoError(t, err)
	}
	require.LessOrEqual(t, window(), int64(startWindow))
	body.Close()
	requireBudgetFree(t)
}

// Short of memory, no window grows, and the ones there are shrink; the data still comes whole.
func TestH_MemoryPressure(t *testing.T) {
	SetMemoryPressure(PressureCritical)
	defer SetMemoryPressure(PressureNone)
	var conn *Conn
	get, _ := open(t, 5*time.Millisecond, func(c net.Conn) net.Conn { conn = newConn(c, startWindow, pressureWindow); return conn })
	const size = 4 << 20
	body := get(size)
	first := make([]byte, size/2)
	_, err := io.ReadFull(body, first)
	require.NoError(t, err)
	conn.access.Lock()
	require.EqualValues(t, pressureWindow, conn.streams[1].window)
	conn.access.Unlock()
	rest, err := io.ReadAll(body)
	require.NoError(t, err)
	require.True(t, bytes.Equal(pattern(size), append(first, rest...)))
}

// Before the reset is near, windows only go back to their first size: 64 KB are 5 Mbit/s at 100 ms.
func TestH_MemoryWarning(t *testing.T) {
	SetMemoryPressure(PressureWarning)
	defer SetMemoryPressure(PressureNone)
	var conn *Conn
	get, _ := open(t, 5*time.Millisecond, func(c net.Conn) net.Conn { conn = newConn(c, startWindow, pressureWindow); return conn })
	body := get(4 << 20)
	defer body.Close()
	_, err := io.CopyN(io.Discard, body, 2<<20)
	require.NoError(t, err)
	conn.access.Lock()
	defer conn.access.Unlock()
	require.EqualValues(t, startWindow, conn.streams[1].window)
}

// Streams that were fast and stay open without data must not keep the budget from new ones.
func TestH_IdleStreamsGiveUpTheirShare(t *testing.T) {
	requireBudgetFree(t)
	conn := newConn(memoryConn{}, startWindow, pressureWindow)
	defer conn.end()
	conn.clientWindow = 4 << 20
	now := time.Now()
	// fast reads until the window is as large as the budget lets it be
	run := func(id uint32) int64 {
		s := conn.streams[id]
		s.useful, s.paceStart = 1<<30, now // the line carries any speed
		for range 2100 {                   // up to eight times 4 MB, the proof it takes when memory is short
			s.roundStart = time.Now() // received has the real clock: a round lasts microseconds
			conn.received(16<<10, frameData, 0, id)
			conn.update(s, 16<<10, now)
		}
		return s.window
	}
	for id := uint32(1); id <= 9; id += 2 {
		conn.sent(frameHeaders, id)
	}
	for id := uint32(1); id <= 7; id += 2 {
		run(id)
	}
	require.LessOrEqual(t, grown.Load(), testBudget)
	require.Less(t, run(9), int64(2<<20)) // all in use: too little is left

	for id := uint32(1); id <= 7; id += 2 {
		conn.streams[id].lastUsed.Store(now.Add(-2 * idleAfter).UnixNano())
	}
	conn.streams[1].unread.Store(1 << 20) // not read: this one is memory, and keeps its share
	require.EqualValues(t, 4<<20, run(9))
	require.False(t, conn.streams[1].idle.Load())
	require.True(t, conn.streams[3].idle.Load())
	require.LessOrEqual(t, grown.Load(), testBudget)

	// they carry data again: their windows count, and all shrink until they fit
	for range 3 {
		for id := uint32(3); id <= 9; id += 2 {
			run(id)
		}
	}
	require.False(t, conn.streams[3].idle.Load())
	require.LessOrEqual(t, grown.Load(), testBudget)
	conn.end()
	require.Zero(t, grown.Load())
	require.Empty(t, aboveStart)
}

// All streams together grow by no more than the budget, and a stream without a share still runs.
func TestH_GrowthBudget(t *testing.T) {
	require.Zero(t, grown.Load())
	addGrown(testBudget)
	defer addGrown(-testBudget)
	get, _ := open(t, 5*time.Millisecond, managed)
	got, err := io.ReadAll(get(4 << 20))
	require.NoError(t, err)
	require.Len(t, got, 4<<20)
	require.EqualValues(t, testBudget, grown.Load())
}

// chunked writes in pieces of n bytes: bufio cuts the client's frames where its buffer ends.
type chunked struct {
	*Conn
	n int
}

func (c chunked) Write(p []byte) (int, error) {
	for i := 0; i < len(p); i += c.n {
		if _, err := c.Conn.Write(p[i:min(i+c.n, len(p))]); err != nil {
			return i, err
		}
	}
	return len(p), nil
}

// However the client's writes cut its frames, the server gets whole ones.
func TestH_CutFrames(t *testing.T) {
	for _, n := range []int{1, 3, 10, 13} {
		get, _ := open(t, 0, func(c net.Conn) net.Conn { return chunked{newConn(c, startWindow, pressureWindow), n} })
		const size = 3 << 20
		got, err := io.ReadAll(get(size))
		require.NoError(t, err, n)
		require.True(t, bytes.Equal(pattern(size), got), n)
	}
}

func TestH_OffElsewhere(t *testing.T) {
	c, _ := net.Pipe()
	if !Enabled {
		require.Equal(t, c, NewConn(c))
	}
}

type memoryConn struct {
	net.Conn
	data []byte
}

func (c memoryConn) Read(p []byte) (int, error)  { return copy(p, c.data), nil }
func (c memoryConn) Write(p []byte) (int, error) { return len(p), nil }

// What the package costs for each 16 KB received and the WINDOW_UPDATE that follows.
func BenchmarkFrame(b *testing.B) {
	frame := append([]byte{0, 0x40, 0, frameData, 0, 0, 0, 0, 1}, make([]byte, 16<<10)...)
	conn := newConn(memoryConn{data: frame}, startWindow, pressureWindow)
	conn.skip, conn.clientWindow = 0, 4<<20
	conn.sent(frameHeaders, 1)
	update := []byte{0, 0, 4, frameWindowUpdate, 0, 0, 0, 0, 1, 0, 0, 0x40, 0}
	buffer := make([]byte, len(frame))
	b.SetBytes(16 << 10)
	b.ReportAllocs()
	for b.Loop() {
		conn.Read(buffer)
		conn.Write(update)
	}
	conn.end()
}
