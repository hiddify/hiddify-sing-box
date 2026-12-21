package route

import (
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The tests of the pacing's logic run on a paceClock, which moves only when a read or a wait sleeps
// on it: the waits take exactly as long as they ask, as on a host with fine timers, and the results
// do not depend on how finely the host sleeps or how busy it is.

// paceClock is a clock that moves only when the test sleeps on it.
type paceClock struct{ now time.Time }

func (c *paceClock) Now() time.Time        { return c.now }
func (c *paceClock) Sleep(d time.Duration) { c.now = c.now.Add(d) }

// usePaceClock makes the pacing read and sleep on a paceClock for the rest of the test.
func usePaceClock(t *testing.T) *paceClock {
	t.Helper()
	if pacingDisabled {
		t.Skip("pacing is off")
	}
	clock := &paceClock{now: time.Now()}
	now, sleep, off, trips := paceNow, paceSleep, pacingOff.Load(), pacingTrips.Load()
	paceNow, paceSleep = clock.Now, clock.Sleep
	pacingOff.Store(0)
	t.Cleanup(func() {
		paceNow, paceSleep = now, sleep
		pacingOff.Store(off)
		pacingTrips.Store(trips)
	})
	return clock
}

// arrivingConn is a socket that a download arrives on in TCP segments at rate bytes a second: a
// read takes what has arrived, and waits for the next segment when nothing has.
type arrivingConn struct {
	net.Conn
	clock   *paceClock
	rate    float64 // bytes a second
	due     float64 // arrived and not read yet
	last    time.Time
	written func() // called on every read: what the connection sends meanwhile
}

const segment = 1400

func newArrivingConn(clock *paceClock, rate float64) *arrivingConn {
	return &arrivingConn{clock: clock, rate: rate, last: clock.Now()}
}

func (c *arrivingConn) arrive() {
	now := c.clock.Now()
	c.due += c.rate * now.Sub(c.last).Seconds()
	c.last = now
}

// setRate changes the rate from now on.
func (c *arrivingConn) setRate(rate float64) {
	c.arrive()
	c.rate = rate
}

func (c *arrivingConn) Read(b []byte) (int, error) {
	if c.written != nil {
		c.written()
	}
	c.clock.Sleep(2 * time.Microsecond) // the read itself
	c.arrive()
	if c.due < segment {
		c.clock.Sleep(time.Duration((segment-c.due)/c.rate*float64(time.Second)) + 1)
		c.arrive()
	}
	n := min(len(b), int(c.due)/segment*segment)
	c.due -= float64(n)
	return n, nil
}

// readFor reads conn through pace for d of the test's clock, and tells how much it read, in how
// many reads, and whether any of them was paced.
func readFor(t *testing.T, clock *paceClock, conn net.Conn, pace *readPace, d time.Duration) (bytes int, reads int, waited bool) {
	t.Helper()
	buffer := make([]byte, 64<<10)
	for deadline := clock.Now().Add(d); clock.Now().Before(deadline); {
		n, err := pace.read(conn, buffer)
		require.NoError(t, err)
		bytes += n
		reads++
		waited = waited || pace.wait > 0
	}
	return
}

// segmentConn is a socket that data arrives on in TCP segments: a Read returns what has arrived,
// and waits for the next segment when nothing has.
type segmentConn struct {
	net.Conn
	mu      sync.Mutex
	ready   *sync.Cond
	waiting int
	closed  bool
	reads   int
}

func newSegmentConn() *segmentConn {
	c := &segmentConn{}
	c.ready = sync.NewCond(&c.mu)
	return c
}

func (c *segmentConn) arrive(n int) {
	c.mu.Lock()
	c.waiting += n
	c.mu.Unlock()
	c.ready.Signal()
}

func (c *segmentConn) end() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	c.ready.Signal()
}

func (c *segmentConn) Read(b []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for c.waiting == 0 {
		if c.closed {
			return 0, io.EOF
		}
		c.ready.Wait()
	}
	c.reads++
	n := min(len(b), c.waiting)
	c.waiting -= n
	return n, nil
}

// A fast download is read in batches: the reads of a connection that brings 20 MB a second find
// tens of segments waiting, not one, and nothing of it is held back.
func TestH_ReadPaceBatchesAFastDownload(t *testing.T) {
	clock := usePaceClock(t)
	const rate = 20 << 20
	conn := newArrivingConn(clock, rate)
	var pace readPace
	const d = 1500 * time.Millisecond
	total, reads, waited := readFor(t, clock, conn, &pace, d)
	require.True(t, waited)
	conn.arrive()
	require.Less(t, conn.due, float64(2*paceBatch), "the download is not held back")
	t.Logf("%d bytes in %d reads: %d bytes a read", total, reads, total/reads)
	require.Greater(t, total/reads, 8*segment, "a paced read takes many segments")
}

// A slow connection is not paced: each read returns as soon as its data arrives.
func TestH_ReadPaceLeavesASlowConnectionAlone(t *testing.T) {
	clock := usePaceClock(t)
	// a request and its answer, again and again: 1400 bytes every 2 ms is 700 KB a second
	conn := newArrivingConn(clock, 700<<10)
	var pace readPace
	buffer := make([]byte, 64<<10)
	for range 200 {
		asked := clock.Now()
		n, err := pace.read(conn, buffer)
		require.NoError(t, err)
		require.Equal(t, segment, n)
		require.Less(t, clock.Now().Sub(asked), 2100*time.Microsecond)
	}
	require.Zero(t, pace.wait, "a slow connection's reads never wait")
}

// A connection that was fast and then slows down is read at once again.
func TestH_ReadPaceStopsWhenTheDownloadSlows(t *testing.T) {
	clock := usePaceClock(t)
	conn := newArrivingConn(clock, 20<<20)
	var pace readPace
	_, _, waited := readFor(t, clock, conn, &pace, 300*time.Millisecond)
	require.True(t, waited, "paced while it was fast")
	// now a trickle: 1400 bytes every 2 ms
	conn.setRate(700 << 10)
	readFor(t, clock, conn, &pace, 4*paceWindow)
	require.Zero(t, pace.wait, "not paced once it is slow")
}

// Where the system holds timers back (a process in the background), a short wait turns into a
// long one: after a few of those, pacing goes off for every connection, and reads return at once.
func TestH_ReadPaceGoesOffWhenWaitsComeLate(t *testing.T) {
	if pacingDisabled {
		t.Skip("pacing is off")
	}
	defer func(sleep func(time.Duration)) { paceSleep = sleep }(paceSleep)
	defer pacingOff.Store(0)
	const late = 2*time.Millisecond + paceSlack + 3*time.Millisecond
	paceSleep = func(time.Duration) { time.Sleep(late) }
	conn := newSegmentConn()
	pace := readPace{wait: time.Millisecond, drained: true}
	buffer := make([]byte, 64<<10)
	for i := 0; i < paceLateMax; i++ {
		require.NotZero(t, pace.wait)
		conn.arrive(1400)
		_, err := pace.read(conn, buffer)
		require.NoError(t, err)
		pace.wait, pace.drained = max(pace.wait, 1), true // as a fast connection would set it again
		if i == paceLateMax-1 {
			break
		}
	}
	require.Greater(t, pacingOff.Load(), time.Now().UnixNano(), "pacing is off for a while")
	// another connection, fast: its read does not wait
	other := readPace{wait: time.Millisecond, drained: true}
	conn.arrive(1400)
	asked := time.Now()
	_, err := other.read(conn, buffer)
	require.NoError(t, err)
	require.Less(t, time.Since(asked), late)
	require.Zero(t, other.wait)
}

// answerConn is a peer on the local network that answers at once: each read returns one answer,
// which is there a moment after the read before it returned, and nothing more arrives while the
// reader waits.
type answerConn struct {
	net.Conn
	clock  *paceClock
	answer time.Duration // how long the peer takes
	size   int
	last   time.Time // when the read before returned
}

func (c *answerConn) Read(b []byte) (int, error) {
	if ready := c.last.Add(c.answer); c.clock.Now().Before(ready) {
		c.clock.Sleep(ready.Sub(c.clock.Now()))
	}
	c.last = c.clock.Now()
	return c.size, nil
}

// An exchange of questions and answers with a peer that answers at once (a database, a file
// server on the local network) is fast enough to be paced, and pacing only makes every answer
// late. The trial sees that it got slower and leaves it alone, for longer each time.
func TestH_ReadPaceLeavesAnExchangeAlone(t *testing.T) {
	for _, exchange := range []struct {
		name   string
		answer time.Duration
		size   int
	}{
		// 80 MB a second at its own speed, 12 while paced
		{"fast", 100 * time.Microsecond, 8 << 10},
		// 8 MB a second at its own speed, less than 3 while paced: too slow to be paced, it was read at
		// once for a window, was paced again the next, and was never tried
		{"too slow when paced", time.Millisecond, 8 << 10},
	} {
		t.Run(exchange.name, func(t *testing.T) {
			clock := usePaceClock(t)
			conn := &answerConn{clock: clock, answer: exchange.answer, size: exchange.size, last: clock.Now()}
			var pace readPace
			_, _, waited := readFor(t, clock, conn, &pace, 400*time.Millisecond)
			require.True(t, waited, "it is fast enough to be paced")
			require.Zero(t, pace.wait, "pacing slowed it, so it is left alone")
			require.Equal(t, paceAloneFor, pace.aloneFor)
			require.True(t, pace.alone.After(clock.Now().Add(paceAloneFor-time.Second)))
			// and from then on it is as fast as it was
			bytes, _, waited := readFor(t, clock, conn, &pace, 200*time.Millisecond)
			require.False(t, waited, "left alone, its reads do not wait")
			require.GreaterOrEqual(t, float64(bytes), 0.95*0.2*float64(exchange.size)/exchange.answer.Seconds(), "it runs at its own speed")
			// when it is tried again and slows again, it is left alone twice as long
			pace.alone = clock.Now()
			readFor(t, clock, conn, &pace, 400*time.Millisecond)
			require.Zero(t, pace.wait)
			require.Equal(t, 2*paceAloneFor, pace.aloneFor)
		})
	}
}

// A connection that pacing slows is found out whenever that happens, not only when it is paced
// anew: a download that turns into an exchange of questions and answers on the same connection
// (the next request on a kept-alive connection) is left alone too.
func TestH_ReadPaceWatchesAPacedConnection(t *testing.T) {
	clock := usePaceClock(t)
	conn := newArrivingConn(clock, 20<<20)
	var pace readPace
	_, _, waited := readFor(t, clock, conn, &pace, 600*time.Millisecond)
	require.True(t, waited, "the download is paced")
	require.Zero(t, pace.aloneFor)
	require.Positive(t, pace.tries, "and was tried without the waits, which cost it nothing")
	require.NotZero(t, pace.wait)
	// now the peer answers at once, 16 KB a question: 16 MB a second if nothing holds it back
	exchange := &answerConn{clock: clock, answer: time.Millisecond, size: 16 << 10, last: clock.Now()}
	buffer := make([]byte, 64<<10)
	for deadline := clock.Now().Add(300 * time.Millisecond); clock.Now().Before(deadline) && pace.aloneFor == 0; {
		_, err := pace.read(exchange, buffer)
		require.NoError(t, err)
	}
	require.Equal(t, paceAloneFor, pace.aloneFor, "pacing slowed it, so it is left alone")
	require.Zero(t, pace.wait)
}

// windowConn is a sender behind a window, as a multiplexer's stream is: it sends at rate until
// window bytes wait to be read, and then no more until they are read. While full is set it has
// more than any read asks for, as a reader slower than the sender finds it.
type windowConn struct {
	net.Conn
	clock   *paceClock
	rate    float64 // bytes a second
	window  int
	full    bool
	waiting int
	last    time.Time // when waiting was last brought up to date
}

func (c *windowConn) Read(b []byte) (int, error) {
	if c.full {
		c.clock.Sleep(40 * time.Microsecond) // the reader: 1.6 GB a second
		c.last = c.clock.Now()
		return len(b), nil
	}
	for {
		now := c.clock.Now()
		c.waiting = min(c.window, c.waiting+int(c.rate*now.Sub(c.last).Seconds()))
		c.last = now
		if c.waiting > 0 {
			break
		}
		c.clock.Sleep(5 * time.Microsecond)
	}
	n := min(len(b), c.waiting)
	c.waiting -= n
	return n, nil
}

// A sender behind a window, whose reads pacing holds back, is found out and read at once. A
// yamux download over loopback ran at 4 Gbit/s instead of 11: at first its reader was the slower
// side and never found the socket empty, so it kept its speed while paced; then it found the
// socket empty once, waited 250 microseconds while the stream's 256 KB window filled and the
// sender stopped, and from then on waited before every read, past the trial that watched only
// the first windows of pacing.
func TestH_ReadPaceFindsASenderBehindAWindow(t *testing.T) {
	clock := usePaceClock(t)
	require.Equal(t, paceMinWait, paceWait(1<<30), "a very fast connection waits the shortest wait")
	require.Equal(t, paceMaxWait, paceWait(paceFrom))
	require.Zero(t, paceWait(paceFrom-1))

	const rate = 2 << 30
	// run reads as a reader that is the slower side for a while, and then has caught up and finds
	// what the window lets the sender send
	run := func(pace *readPace) (bytes int) {
		// getting up to speed: paced first at 8 MB a second, the rate a slower start takes the
		// place of the connection's own
		ramp := &windowConn{clock: clock, rate: 8 << 20, window: 256 << 10, last: clock.Now()}
		readFor(t, clock, ramp, pace, 3*paceWindow)
		conn := &windowConn{clock: clock, rate: rate, window: 256 << 10, full: true, last: clock.Now()}
		readFor(t, clock, conn, pace, 8*paceWindow)
		conn.full = false
		bytes, _, _ = readFor(t, clock, conn, pace, 600*time.Millisecond)
		return
	}
	never := run(&readPace{alone: clock.Now().Add(time.Hour)}) // a connection that is left alone
	var pace readPace
	bytes := run(&pace)
	t.Logf("%d MB read, %d MB by a connection that is never paced", bytes>>20, never>>20)
	require.Greater(t, float64(bytes), 0.85*float64(never), "the reads of a sender behind a window waited")
	require.Zero(t, pace.wait, "found out, it is read at once")
	require.NotZero(t, pace.aloneFor)
}

// A connection that sends more than it receives is not paced: what comes in, acknowledgements
// and window updates of an upload over HTTP/2 or a multiplexer, is read at once. Read late, they
// held an XHTTP upload at 6.8 Gbit/s where it ran at 9.1.
func TestH_ReadPaceLeavesAnUploadAlone(t *testing.T) {
	clock := usePaceClock(t)
	var pace readPace
	// window updates, 8 MB a second of them: fast enough to be paced on their own
	conn := newArrivingConn(clock, 8<<20)
	last := clock.Now()
	conn.written = func() { // the upload: 64 MB a second
		pace.written.Add(int64(64 << 20 * clock.Now().Sub(last).Seconds()))
		last = clock.Now()
	}
	_, _, waited := readFor(t, clock, conn, &pace, 300*time.Millisecond)
	require.False(t, waited, "the reads of a connection that sends more than it receives waited")
	// the same reads without the upload are paced
	pace = readPace{}
	conn.written = nil
	_, _, waited = readFor(t, clock, conn, &pace, 300*time.Millisecond)
	require.True(t, waited, "a download as fast is paced")
}

// datagramConn is a connected UDP socket: a read returns one datagram.
type datagramConn struct {
	net.Conn
	reads int
}

func (c *datagramConn) LocalAddr() net.Addr { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1} }

func (c *datagramConn) RemoteAddr() net.Addr {
	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 2}
}

func (c *datagramConn) Read(b []byte) (int, error) {
	c.reads++
	return 1200, nil
}

func (c *datagramConn) Close() error { return nil }

type streamAddrConn struct{ net.Conn }

func (c *streamAddrConn) LocalAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1}
}

// A datagram socket is not paced: each of its reads returns one datagram, never "all that
// arrived", so a wait before every read made a QUIC connection crawl.
func TestH_ReadPaceLeavesDatagramsAlone(t *testing.T) {
	require.True(t, isStream(&streamAddrConn{}))
	conn := &datagramConn{}
	require.False(t, isStream(conn))
	manager := &ConnectionManager{}
	tracked := manager.TrackConn(conn).(*trackedConn)
	defer tracked.Close()
	buffer := make([]byte, 2048)
	// 20,000 datagrams of 1200 bytes within a moment is far above the rate that paces a stream
	started := time.Now()
	for range 20000 {
		_, err := tracked.Read(buffer)
		require.NoError(t, err)
	}
	require.Less(t, time.Since(started), 500*time.Millisecond, "the reads of a datagram socket waited")
	require.Zero(t, tracked.pace.wait)
}
