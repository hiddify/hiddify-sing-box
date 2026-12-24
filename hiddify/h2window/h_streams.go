package h2window

import "time"

// Streams sizes the receive windows of one connection of a protocol other than HTTP/2, by the same rules and
// from the same memory: whoever has the streams tells what comes and what is read. Any goroutine may call it.
type Streams struct {
	conn  *Conn
	extra int64        // see Extra; under conn.access
	waits func() int64 // see NewRoom
}

// roomStream is the one stream of a room.
const roomStream = 0

// NewStreams is for a QUIC connection whose streams may have windows of up to most bytes, and returns their first
// one. It is nil where windows are not held back, see Enabled.
func NewStreams(most int64) (streams *Streams, first int64) {
	if !Enabled {
		return nil, 0
	}
	first = min(firstWindow(), most)
	streams = newStreams(first, most)
	streams.conn.gaps = true
	return streams, first
}

func newStreams(first, most int64) *Streams {
	conn := newConn(nil, first, min(pressureWindow, first))
	conn.clientWindow = most
	return &Streams{conn: conn}
}

// Received tells of n bytes more of a stream. The first ones make it known, so nothing may be told of one
// after Done.
func (s *Streams) Received(id uint32, n int64) {
	s.conn.access.Lock()
	defer s.conn.access.Unlock()
	if s.conn.closed {
		return
	}
	now := time.Now()
	known := s.conn.streams[id]
	if known == nil {
		known = &stream{window: s.conn.start, roundStart: now}
		known.lastUsed.Store(now.UnixNano())
		s.conn.streams[id] = known
	}
	s.conn.arrived(known, n, now)
}

// Read tells that n bytes more of a stream were read, and returns by how much more the other side may send:
// 0 until that is worth a message of its own. rtt is the shortest round trip, 0 when it is not known.
func (s *Streams) Read(id uint32, n int64, rtt time.Duration) int64 {
	s.conn.access.Lock()
	defer s.conn.access.Unlock()
	if rtt > 0 {
		s.conn.rtt = max(minRTT, rtt)
	}
	stream := s.conn.streams[id]
	if stream == nil {
		return 0
	}
	if stream.last {
		stream.took(n)
		s.conn.setWindow(stream, min(stream.window, stream.unread.Load()))
		return 0
	}
	read := stream.read.Load() + n
	if read < max(min(leastGrant, s.conn.start/2), stream.window/8) {
		stream.read.Store(read)
		return 0
	}
	stream.read.Store(0)
	return s.conn.update(stream, read, time.Now())
}

// Last tells that no more of a stream comes. Its window only gets smaller from now on, down to what waits.
func (s *Streams) Last(id uint32) {
	s.conn.access.Lock()
	defer s.conn.access.Unlock()
	stream := s.conn.streams[id]
	if stream == nil || stream.last {
		return
	}
	stream.last = true
	stream.took(stream.read.Swap(0))
	s.conn.setWindow(stream, min(stream.window, stream.unread.Load()))
}

// Done gives back what a stream has of the budget: nothing of it waits, and no more comes.
func (s *Streams) Done(id uint32) {
	s.conn.access.Lock()
	defer s.conn.access.Unlock()
	s.conn.closeStream(id)
}

// NewRoom is for a connection of its own, with a window that starts at first and grows to most: that of a TCP
// stack. It is nil where windows are not held back. waits is how much came and was not read yet; any
// goroutine may call it, until Close.
func NewRoom(first, most int64, waits func() int64) *Streams {
	if !Enabled {
		return nil
	}
	room := newStreams(first, most)
	room.waits = waits
	return room
}

// Arrived tells that n bytes more came for a room's connection. One that carries data has its share of the
// budget, whether its window grows or not.
func (s *Streams) Arrived(n int64) {
	s.conn.access.Lock()
	defer s.conn.access.Unlock()
	if stream := s.conn.streams[roomStream]; stream != nil {
		stream.used(n, time.Now())
	}
}

// Grow asks for a window of a room of to bytes in place of from, after read bytes were read in all, and
// returns what it may be. What the reader's own count says of the speed is right already; this is about the
// memory.
func (s *Streams) Grow(read, from, to int64) int64 {
	c := s.conn
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return from
	}
	now := time.Now()
	known := c.streams[roomStream]
	if known == nil {
		known = &stream{window: c.start, waits: s.waits}
		known.lastUsed.Store(now.UnixNano())
		c.streams[roomStream] = known
	}
	known.readInAll = read
	if !known.proven && read >= provenAfter {
		budgetAccess.Lock()
		known.proven = true
		known.count()
		budgetAccess.Unlock()
	}
	pool.Check()
	if Pressure(memoryPressure.Load()) != PressureNone || pool.Tight() {
		return from
	}
	known.window = from
	for by := min(to, c.clientWindow) - from; by >= leastGrant; by /= 2 {
		if c.grow(known, by, now) {
			return from + by
		}
	}
	return from
}

// Debt is how much more waits than the streams' windows are: where the server was allowed more at first, see
// quic-go's hDebt. It is short when that is more than the memory has room for.
func (s *Streams) Debt() (debt int64, short bool) {
	s.conn.access.Lock()
	defer s.conn.access.Unlock()
	pool.Check()
	debt = s.debt()
	return debt, debt > pool.Lasting()/4 || debt > 0 && pool.Tight()
}

func (s *Streams) debt() (debt int64) {
	for _, stream := range s.conn.streams {
		debt += max(0, stream.unread.Load()-stream.window)
	}
	return
}

// Extra takes n bytes of the pool for the connection as a whole, if it has so many to spare, or gives them
// back when negative.
func (s *Streams) Extra(n int64) bool {
	s.conn.access.Lock()
	defer s.conn.access.Unlock()
	if s.conn.closed {
		return false // Close gave everything back
	}
	pool.Check()
	if n > 0 && (pool.Tight() || pool.Used()+s.debt()+n > pool.Lasting()/2) {
		return false
	}
	s.extra += n
	pool.Add(n)
	return true
}

// Close gives back what all have.
func (s *Streams) Close() {
	s.conn.end()
	s.conn.access.Lock()
	defer s.conn.access.Unlock()
	pool.Add(-s.extra)
	s.extra = 0
}
