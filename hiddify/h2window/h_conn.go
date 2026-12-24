// Package h2window makes the receive windows of an HTTP/2 client follow what is read and how much
// memory there is.
//
// Go's HTTP/2 client lets the server send 4 MB on every stream before anything of it is read. A
// download that an app takes slower than the network brings it (a paused video, a browser that
// waits for its disk) fills that window, and the data waits in memory: twenty of them took 80 MB,
// and iOS ends a VPN process at 50 MB. A small fixed window would hold that memory back, and every
// fast download too: a stream carries at most one window per round trip.
//
// So a stream starts with a small window. While its data is read as it comes and the window is
// what limits it, the window doubles, up to the client's own; when data waits, or the process is
// short of memory, it shrinks again.
package h2window

import (
	"encoding/binary"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hiddify/dynbuf"
)

const (
	// startWindow is a stream's first window, and the least it shrinks to while memory is enough.
	startWindow = 256 << 10
	// pressureWindow is what a window shrinks to when the process is short of memory.
	pressureWindow = 64 << 10
	// smallPool is so little memory for all windows that streams start with half: what they start with is
	// not counted, and forty of them would hold more than the pool.
	smallPool = 10 << 20
	// idleAfter is how long a stream must carry next to nothing for its window to leave the budget.
	// Two streams that were fast and stay open would hold all of it, and every new one stay slow.
	idleAfter = 3 * time.Second
	// provenAfter is how much an app must have read to show that it goes on reading. Any app takes the first
	// 4 MB at once: they go into the buffers of its socket, also when it reads nothing.
	provenAfter = 6 << 20
	// probingShare is the part of growthBudget, 1/probingShare, for the streams that have not shown it yet.
	probingShare = 4
	// paceTime is how long a stream is watched to see what the line carries.
	paceTime = 500 * time.Millisecond
	// usefulTrips is how many round trips of what the line carries a window may hold: one is needed, a
	// second to see that more would be faster, and the rest is for a speed that goes up and down.
	usefulTrips = 8
	// useStep is the least that counts as use: a keep-alive now and then does not.
	useStep = startWindow / 2

	// The round trip assumed until it is measured, and the least one counted with: it is measured
	// once, on a quiet connection, and gets several times longer when a mobile link is busy.
	defaultRTT = 100 * time.Millisecond
	minRTT     = 50 * time.Millisecond

	// leastGrant is the least worth a WINDOW_UPDATE of its own.
	leastGrant = 32 << 10

	// defaultWindow is HTTP/2's initial window where no SETTINGS changed it.
	defaultWindow = 64<<10 - 1

	prefaceLen = 24 // "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	headerLen  = 9  // of a frame: length (3), type, flags, stream (4)

	frameData         = 0x0
	frameHeaders      = 0x1
	frameRSTStream    = 0x3
	frameSettings     = 0x4
	frameWindowUpdate = 0x8
	frameContinuation = 0x9

	flagEndStream  = 0x1 // of DATA and HEADERS
	flagEndHeaders = 0x4 // of HEADERS and CONTINUATION
	flagAck        = 0x1 // of SETTINGS

	settingInitialWindowSize = 0x4
)

// Enabled says whether NewConn does anything: in iOS's VPN process, and on small devices as routers.
// A variable for the tests.
var Enabled = onSmallDevice()

// pool is the memory the windows share with the other buffers of the process. A variable for the tests.
var pool = dynbuf.Shared

// growthBudget is how much all windows of the process together may be above their first size: what
// was granted can not be taken back from a stream nobody reads any more. An eighth of the pool is
// left to the uploads, whatever downloads run.
func growthBudget() int64 {
	return min(pool.Room()*7/8, pool.Room()-(pool.Used()-grown.Load()))
}

// addGrown counts n bytes more of windows above their first size, less when negative.
func addGrown(n int64) {
	grown.Add(n)
	pool.Add(n)
}

// Pressure is how short of memory the process is.
type Pressure uint32

const (
	PressureNone     Pressure = iota
	PressureWarning           // windows grow no more, and shrink to startWindow
	PressureCritical          // they shrink to pressureWindow
)

var (
	memoryPressure atomic.Uint32
	probing        int64        // of grown, what the streams below provenAfter have; under budgetAccess
	grown          atomic.Int64 // what the windows that count are above their first size, of growthBudget

	budgetAccess sync.Mutex           // taken after a Conn's access
	aboveStart   map[*stream]struct{} // the streams with a window above their first size
)

// SetMemoryPressure tells how short of memory the process is. The OOM killer calls it.
func SetMemoryPressure(pressure Pressure) { memoryPressure.Store(uint32(pressure)) }

// Conn is a client's connection to an HTTP/2 server. It announces a smaller initial window than the
// client does, and changes the increments of the client's WINDOW_UPDATE frames, one of which
// follows what is read from a stream. The server is never allowed more than the client allowed.
type Conn struct {
	net.Conn
	start    int64 // a stream's first window
	least    int64 // what it shrinks to under memory pressure
	reported bool  // see NewReportedConn
	gaps     bool  // data may wait for some before it that was lost, see behind
	doubled  bool  // what waits takes twice its size

	writeAccess sync.Mutex // taken before access; guards the two below
	skip        int        // bytes until the next frame the client writes
	held        []byte     // the start of a frame of which the rest is to come
	inHeaders   bool       // between the frames of one header block, where no other may come

	// of Read, which the client does not call twice at once
	header   [headerLen]byte
	have     int // how much of header is read
	incoming int // how much of the frame's payload is to come

	access       sync.Mutex
	closed       bool
	clientWindow int64 // the initial window the client announced; 0 until then
	initial      int64 // for NewReportedConn: the one the server was told
	settingsSent time.Time
	trafficThen  int64 // traffic at settingsSent
	settled      bool  // the server answered the first SETTINGS
	rtt          time.Duration
	streams      map[uint32]*stream
	total        int64           // received on all streams
	next         func(id uint32) // see OnNextStream
	grants       []byte          // WINDOW_UPDATE frames to write between two of the client's
}

type stream struct {
	window     int64        // what the server may have on the way and unread
	unread     atomic.Int64 // received, and not yet given back by the client
	roundStart time.Time
	round      int64 // received since roundStart

	// what came since paceStart, without the times when nothing did, to see what the line carries
	pace                int64
	paceStart, lastData time.Time
	totalThen           int64 // the connection's total at lastData
	waited              bool  // the measurement has a time without data in it, while others got some
	useful              int64 // the largest window the line has use for, by that; 0 when not known yet

	// for NewReportedConn, in all: what the reader reported, what the client told the server, and
	// what of it the server was granted
	reported, told, granted int64
	readInAll               int64 // what the client gave back in all
	// what the server may have sent in all, and what it is still to be granted when the client
	// allows more
	allowance, owed int64

	read     atomic.Int64 // of unread, what was read but not granted yet: up to an eighth of the window
	step     int64        // received since lastUsed
	lastUsed atomic.Int64 // when useStep was last full, in Unix nanoseconds
	above    int64        // of window, the part for growthBudget; under budgetAccess
	probes   int64        // of above, what counts in probing; under budgetAccess
	proven   bool         // it was read up to provenAfter; changed under budgetAccess and the conn's access
	last     bool         // for Streams, see Last
	waits    func() int64 // for a room, in place of unread and read
	late     time.Time    // see behind
	idle     atomic.Bool  // above does not count now; changed under budgetAccess
}

// took counts what the client has read.
func (s *stream) took(n int64) {
	s.unread.Store(max(0, s.unread.Load()-n))
	s.readInAll += n
}

// NewConn is for the connection the HTTP/2 client uses, inside TLS, before anything is written.
func NewConn(conn net.Conn) net.Conn {
	if !Enabled {
		return conn
	}
	return newConn(conn, firstWindow(), pressureWindow)
}

func firstWindow() int64 {
	if pool.Check(); pool.Lasting() < smallPool {
		return startWindow / 2
	}
	return startWindow
}

// NewReportedConn is for grpc-go, which starts with HTTP/2's own window of 64 KB and measures the
// link with PINGs to raise it, by SETTINGS, up to 16 MB for every stream. All of that stays as it
// is on the wire, but the SETTINGS ask for no more than startWindow. Up to there grpc-go's
// WINDOW_UPDATEs pass unchanged. Above it they come too late, after a quarter of a window larger
// than the server has: whoever reads the streams says what was read with Consumed, and that is
// granted in their place. No message may be larger than half of startWindow.
func NewReportedConn(conn net.Conn) *Conn {
	c := newConn(conn, startWindow, startWindow)
	c.reported = true
	c.clientWindow, c.initial = defaultWindow, defaultWindow
	return c
}

// NewLazyConn is for a client that tells the server what was read half a window at a time, as
// Chromium does with its 6 MB. The server has a smaller window here and would wait for that
// forever, so whoever reads the streams says what was read with Consumed.
func NewLazyConn(conn net.Conn) *Conn {
	c := NewReportedConn(conn)
	c.start, c.least = firstWindow(), pressureWindow
	return c
}

// OnNextStream calls f once with the ID of the next stream the client opens, before the server
// can answer on it.
func (c *Conn) OnNextStream(f func(id uint32)) {
	c.access.Lock()
	defer c.access.Unlock()
	c.next = f
}

// controlled is whether the windows of a reported connection are the package's.
func (c *Conn) controlled() bool { return c.clientWindow >= c.start }

func newConn(conn net.Conn, start, least int64) *Conn {
	return &Conn{Conn: conn, start: start, least: least, skip: prefaceLen, rtt: defaultRTT, streams: make(map[uint32]*stream)}
}

func (c *Conn) Upstream() any { return c.Conn }

func (c *Conn) Close() error {
	c.end()
	return c.Conn.Close()
}

// end gives back what the streams have of the budget.
func (c *Conn) end() {
	c.access.Lock()
	defer c.access.Unlock()
	c.closed = true
	for id := range c.streams {
		c.closeStream(id)
	}
}

func (c *Conn) Write(p []byte) (int, error) {
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	data := p
	owned := false // whether data may be changed: p is the caller's
	if len(c.held) > 0 {
		data = append(c.held, p...)
		c.held = nil
		owned = true
	}
	i := 0
	for i < len(data) {
		if c.skip > 0 {
			n := min(c.skip, len(data)-i)
			c.skip -= n
			i += n
			continue
		}
		rest := data[i:]
		if len(rest) < headerLen {
			break
		}
		length, kind, flags, id := parseHeader(rest)
		if kind == frameWindowUpdate || kind == frameSettings {
			if len(rest) < headerLen+length {
				break
			}
			if !owned {
				data = append([]byte(nil), data...)
				owned = true
			}
			if !c.change(kind, flags, id, data[i+headerLen:i+headerLen+length]) {
				data = append(data[:i], data[i+headerLen+length:]...)
				continue
			}
		} else {
			c.sent(kind, id)
			c.inHeaders = (kind == frameHeaders || kind == frameContinuation) && flags&flagEndHeaders == 0
		}
		c.skip = headerLen + length
	}
	if i < len(data) {
		// a frame cut by the client's write buffer: the rest comes with its next write
		c.held = append([]byte(nil), data[i:]...)
	}
	return len(p), c.send(data[:i:i])
}

// send writes data, and the grants after it when it ends between two frames.
func (c *Conn) send(data []byte) error {
	if c.skip == 0 && !c.inHeaders {
		c.access.Lock()
		data = append(data, c.grants...)
		c.grants = c.grants[:0]
		c.access.Unlock()
	}
	if len(data) == 0 {
		return nil
	}
	traffic.Add(int64(len(data)))
	_, err := c.Conn.Write(data)
	return err
}

// Consumed tells that n bytes of a stream were read, for NewReportedConn. It may be less than what
// was: the client's own count makes up for it.
func (c *Conn) Consumed(id uint32, n int) {
	c.access.Lock()
	s := c.streams[id]
	if s == nil {
		c.access.Unlock()
		return
	}
	s.reported += int64(n)
	if c.controlled() {
		c.credit(id, s)
	}
	ready := len(c.grants) > 0
	c.access.Unlock()
	if ready {
		c.writeAccess.Lock()
		defer c.writeAccess.Unlock()
		_ = c.send(nil) // the client finds a broken connection by itself
	}
}

// credit grants what was read of a stream since the last grant, once it is worth a frame. Neither
// count is ever above what was read, so the larger one is right.
//
// grpc-go takes no more than its window above what it told the server, so a grant beyond that waits
// for its next WINDOW_UPDATE. The window must come this close to grpc-go's: it raises its own only
// while two thirds of it arrive in a round trip, and with less a download stayed slow for good.
func (c *Conn) credit(id uint32, s *stream) {
	read := max(s.reported, s.told) - s.granted
	if read >= max(leastGrant, s.window/8) {
		s.granted += read
		s.owed += c.update(s, read, time.Now())
		read = 0
	}
	s.read.Store(read)
	increment := min(s.owed, c.clientWindow+s.told-s.allowance)
	if increment < min(leastGrant, s.owed) || increment <= 0 {
		return
	}
	s.owed -= increment
	s.allowance += increment
	frame := [headerLen + 4]byte{2: 4, 3: frameWindowUpdate}
	binary.BigEndian.PutUint32(frame[5:], id)
	binary.BigEndian.PutUint32(frame[headerLen:], uint32(increment))
	c.grants = append(c.grants, frame[:]...)
}

func (c *Conn) sent(kind byte, id uint32) {
	c.access.Lock()
	defer c.access.Unlock()
	switch kind {
	case frameHeaders:
		// a second HEADERS of a stream is its trailers
		if c.closed || c.streams[id] != nil {
			return
		}
		if c.next != nil {
			c.next(id)
			c.next = nil
		}
		window := c.start
		if c.reported {
			window = c.initial
		} else if c.clientWindow <= c.start {
			return
		}
		s := &stream{window: window, allowance: window, roundStart: time.Now()}
		s.lastUsed.Store(s.roundStart.UnixNano())
		c.streams[id] = s
	case frameRSTStream:
		c.closeStream(id)
	}
}

// change rewrites the payload of a SETTINGS or WINDOW_UPDATE frame of the client, or says that the
// frame is to be left out.
func (c *Conn) change(kind, flags byte, id uint32, payload []byte) (keep bool) {
	c.access.Lock()
	defer c.access.Unlock()
	if kind == frameSettings {
		if flags&flagAck != 0 || !c.settingsSent.IsZero() && !c.reported {
			return true
		}
		if c.settingsSent.IsZero() {
			c.settingsSent, c.trafficThen = time.Now(), traffic.Load()
		}
		for ; len(payload) >= 6; payload = payload[6:] {
			if binary.BigEndian.Uint16(payload) == settingInitialWindowSize {
				c.clientWindow = int64(binary.BigEndian.Uint32(payload[2:]))
				if c.clientWindow > c.start {
					binary.BigEndian.PutUint32(payload[2:], uint32(c.start))
				}
				if c.reported {
					c.announced(min(c.clientWindow, c.start))
				}
			}
		}
		return true
	}
	s := c.streams[id]
	if s == nil || len(payload) != 4 {
		return true
	}
	increment := int64(binary.BigEndian.Uint32(payload) & (1<<31 - 1))
	if c.reported {
		s.told += increment
		if c.controlled() {
			c.credit(id, s)
			return false
		}
		s.granted += increment
		s.allowance += increment
		s.took(increment)
		return true
	}
	binary.BigEndian.PutUint32(payload, uint32(c.update(s, increment, time.Now())))
	return true
}

// announced follows a new initial window, which changes the window of every open stream too.
func (c *Conn) announced(initial int64) {
	for _, s := range c.streams {
		c.setWindow(s, s.window+initial-c.initial)
		s.allowance += initial - c.initial
	}
	c.initial = initial
}

// update is the increment to send when the client has read increment bytes of a stream.
func (c *Conn) update(s *stream, increment int64, now time.Time) int64 {
	s.took(increment)
	if !s.proven && s.readInAll >= provenAfter {
		budgetAccess.Lock()
		s.proven = true
		s.count() // here, not when it grows: one that is large enough would keep its part of probing
		budgetAccess.Unlock()
	}
	unread := c.behind(s, now)
	pool.Check()
	pressure := Pressure(memoryPressure.Load())
	if pool.Tight() {
		pressure = PressureCritical
	}
	least := c.start
	if pressure == PressureCritical {
		least = c.least
	}
	excess := s.window - least
	if pressure == PressureNone && unread < s.window/2 {
		// all is well with this stream, but idle ones that carry data again may need their share back
		excess = min(s.window-max(least, startWindow), grown.Load()-growthBudget())
	}
	excess = max(excess, s.tooLarge(c, now)) // of the line, or of an app that reads slowly
	switch {
	case excess > 0:
		// an increment of 0 is an error in HTTP/2
		by := min(increment-1, excess)
		if by > 0 {
			c.setWindow(s, s.window-by)
			return increment - by
		}
	case pressure == PressureNone && unread <= s.window/4:
		// Half a window in two round trips: the window may be what holds the stream back. It
		// stops growing at four times what the speed needs, so a round trip that gets longer
		// under load does not hold it back either.
		if s.round < s.window/2 || now.Sub(s.roundStart) > 2*c.rtt {
			break
		}
		by := min(s.window, c.clientWindow-s.window)
		if s.window < startWindow {
			by = min(by, startWindow-s.window) // a step past it may be refused, and this one is not
		}
		if s.useful > 0 && s.window+by > s.useful {
			break // a full line brings data in bursts, each of which looks fast
		}
		if s.useful == 0 && s.window+by > 2*c.start && c.least < c.start {
			break // and with pauses so long that there was nothing to measure yet; grpc-go needs it at once
		}
		if by > 0 && c.grow(s, by, now) {
			s.round, s.roundStart = 0, now
			return increment + by
		}
	}
	return increment
}

// tooLarge is how much larger the window is than the line has use for. The window is what the server
// may have on the way: more than a round trip carries only waits in front of the slowest part of the
// line, together with everything else that goes there. Twenty downloads with 256 KB each had 2 seconds
// of data waiting on a line of 50 Mbit/s.
func (s *stream) tooLarge(c *Conn, now time.Time) int64 {
	if took := now.Sub(s.paceStart); took >= paceTime {
		least := c.least
		if s.waited {
			least = c.start // it may have been the server's pause after all
		}
		s.useful = max(least, int64(usefulTrips*float64(s.pace)/took.Seconds()*c.rtt.Seconds()))
		s.pace, s.paceStart, s.waited = 0, now, false
	}
	if s.useful == 0 || s.window <= s.useful {
		return 0
	}
	if s.useful == c.start {
		return s.window - c.start
	}
	return s.window - max(c.least, s.useful/2)
}

// behind is what waits for the reader. Where data may be lost on the way, all that came after it waits too,
// and is read at once when it comes again: that is not a slow app, unless it lasts.
func (c *Conn) behind(s *stream, now time.Time) int64 {
	unread := s.unread.Load()
	if !c.gaps {
		return unread
	}
	if unread <= s.window/4 {
		s.late = time.Time{}
		return unread
	}
	if s.late.IsZero() {
		s.late = now
	}
	if now.Sub(s.late) < 4*c.rtt {
		return 0
	}
	return unread
}

// above is what a window counts for growthBudget.
func (c *Conn) above(window int64) int64 {
	above := max(0, window-c.start)
	if c.doubled {
		above *= 2
	}
	return above
}

func (c *Conn) setWindow(s *stream, window int64) {
	s.window = window
	if above := c.above(window); above != 0 || s.above != 0 {
		budgetAccess.Lock()
		s.setAbove(above)
		budgetAccess.Unlock()
	}
}

// grow makes a window larger if the budget allows it, with what idle streams have of it.
func (c *Conn) grow(s *stream, by int64, now time.Time) bool {
	above := c.above(s.window + by)
	budgetAccess.Lock()
	defer budgetAccess.Unlock()
	need := above - s.above
	allowed := func() bool {
		if need <= 0 {
			return true // back to its first window, which is not counted
		}
		if !s.proven {
			return probing+need <= growthBudget()/probingShare && grown.Load()+need <= growthBudget()
		}
		// up to the ordinary first window the budget does not matter: where streams start with half, those
		// that are read could never have it once the pool is full
		return s.window+by <= startWindow || grown.Load()+need <= growthBudget()
	}
	if !allowed() {
		for other := range aboveStart {
			if other != s && !other.idle.Load() && other.isIdle(now) {
				other.idle.Store(true)
				addGrown(-other.above)
				other.count()
			}
		}
		if !allowed() {
			return false
		}
	}
	s.window += by
	s.setAbove(above)
	return true
}

// setAbove needs budgetAccess, as grow holds it.
func (s *stream) setAbove(above int64) {
	if !s.idle.Load() {
		addGrown(above - s.above)
	}
	s.above = above
	if above > 0 {
		if aboveStart == nil {
			aboveStart = make(map[*stream]struct{})
		}
		aboveStart[s] = struct{}{}
	} else {
		delete(aboveStart, s)
		s.idle.Store(false)
	}
	s.count()
}

// count brings the stream's part of probing up to date. It needs budgetAccess.
func (s *stream) count() {
	var probes int64
	if !s.proven && !s.idle.Load() {
		probes = s.above
	}
	probing += probes - s.probes
	s.probes = probes
}

// isIdle is whether a stream carries next to nothing, and nothing of it waits: one that nobody
// reads (a paused video) keeps its share, as its window is memory.
func (s *stream) isIdle(now time.Time) bool {
	return now.UnixNano()-s.lastUsed.Load() > int64(idleAfter) && s.waiting() < useStep
}

// waiting is what came and nobody read.
func (s *stream) waiting() int64 {
	if s.waits != nil {
		return s.waits()
	}
	return s.unread.Load() - s.read.Load()
}

// used counts what came. A stream that was idle has its share of the budget again, which may then
// be exceeded: update shrinks the windows that carry data until all fit.
func (s *stream) used(n int64, now time.Time) {
	if s.step += n; s.step < useStep {
		return
	}
	s.step = 0
	s.lastUsed.Store(now.UnixNano())
	if s.idle.Load() {
		budgetAccess.Lock()
		if s.idle.Swap(false) {
			addGrown(s.above)
			s.count()
		}
		budgetAccess.Unlock()
	}
}

func (c *Conn) closeStream(id uint32) {
	if s := c.streams[id]; s != nil {
		c.setWindow(s, 0)
		delete(c.streams, id)
	}
}

func (c *Conn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	traffic.Add(int64(n))
	c.scan(p[:n])
	if err != nil {
		if netErr, ok := err.(net.Error); !ok || !netErr.Timeout() {
			c.end()
		}
	}
	return n, err
}

func (c *Conn) scan(p []byte) {
	for len(p) > 0 {
		if c.incoming > 0 {
			n := min(c.incoming, len(p))
			c.incoming -= n
			p = p[n:]
			continue
		}
		n := copy(c.header[c.have:], p)
		c.have += n
		p = p[n:]
		if c.have < headerLen {
			return
		}
		c.have = 0
		length, kind, flags, id := parseHeader(c.header[:])
		c.incoming = length
		c.received(length, kind, flags, id)
	}
}

func (c *Conn) received(length int, kind, flags byte, id uint32) {
	switch kind {
	case frameData, frameHeaders, frameRSTStream, frameSettings:
	default:
		return
	}
	c.access.Lock()
	defer c.access.Unlock()
	if kind == frameSettings {
		if flags&flagAck != 0 && !c.settingsSent.IsZero() && !c.settled {
			c.settled = true
			c.rtt = max(minRTT, leastRTT(c.Conn, time.Since(c.settingsSent), traffic.Load()-c.trafficThen < quietTraffic))
		}
		return
	}
	s := c.streams[id]
	if s == nil {
		return
	}
	if kind == frameRSTStream || flags&flagEndStream != 0 {
		c.closeStream(id) // the client gives no more window to it
		return
	}
	if kind == frameData {
		c.arrived(s, int64(length), time.Now())
	}
}

// arrived counts n bytes that came for a stream. It needs access.
func (c *Conn) arrived(s *stream, n int64, now time.Time) {
	if now.Sub(s.roundStart) > 2*c.rtt {
		s.round, s.roundStart = 0, now
	}
	// A pause of the server does not count. One of an app that has data to read does, and one in which
	// the connection brought as much for others: there the line is full, and this one had to wait.
	if s.lastData.IsZero() {
		s.paceStart = now
	} else if now.Sub(s.lastData) > paceTime && s.waiting() < useStep {
		if s.waited = c.total-s.totalThen >= c.start; !s.waited {
			s.pace, s.paceStart = 0, now
		}
	}
	c.total += n
	s.totalThen = c.total
	s.pace += n
	s.lastData = now
	s.unread.Add(n)
	s.round += n
	s.used(n, now)
}

func parseHeader(h []byte) (length int, kind, flags byte, id uint32) {
	return int(h[0])<<16 | int(h[1])<<8 | int(h[2]), h[3], h[4], binary.BigEndian.Uint32(h[5:]) & (1<<31 - 1)
}
