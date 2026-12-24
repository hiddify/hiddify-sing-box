// Package dynbuf sizes the buffers of many connections by what each needs and by the memory there is.
//
// A buffer of a fixed size is wrong twice: too small for a fast connection, and too large for the
// fifty slow ones that fill it all the same, as an app writes faster than any network sends. On a
// phone's VPN process (50 MB on iOS) or a router that ends the process.
//
// So a Size works like TCP's window. It starts at First, or at Least when many share the memory, and
// doubles while the buffer is what holds the connection back. On a slow network, where more would only
// wait, it is halved. All sizes share a Pool, a part of the memory that is free now: when they hold more
// than that, every one of them is halved. A connection that rests gives its share back.
//
// Nothing runs in the background: the memory is looked at only while data moves. Everything here may
// be used by any number of goroutines at once. No call waits for another connection, and each connection
// costs one small struct.
package dynbuf

import (
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/memory"
)

const (
	// Least is what a buffer is halved to at the least.
	Least = 64 << 10
	// First is what a buffer starts with while half of the pool is free: a small transfer goes out at
	// once, and one that is smaller does not take it.
	First = 256 << 10
	// Worth is how long a buffer should take to send, where nothing else says so. One that lasts
	// longer is not what holds the connection back: more would only wait in it.
	Worth = 30 * time.Millisecond
	// RestAfter is how long nothing must be sent for a connection to give its share back.
	RestAfter = time.Second

	// share is the part of the free memory, 1/share, that the buffers may hold together; most is the
	// limit where there is plenty.
	share = 2
	most  = 64 << 20
	// tight is so little free memory that every buffer goes back to Least at once. In a process with a
	// limit it is a tenth of that, when less.
	tight = 5 << 20
	// smallDevice is the memory of a device, or of its container, where windows are held back too.
	smallDevice = 512 << 20

	checkEvery = 250 * time.Millisecond
	// calm is how long no buffer grows after all were halved: the memory is free only once what they
	// hold is sent, and growing meanwhile would swing up and down.
	calm = time.Second
)

// started is what the times here count from. They are of the monotonic clock: with the time of day,
// a clock that is set back would stop every look at the memory until it is that late again.
var started = time.Now()

func now() int64 { return int64(time.Since(started)) + 1 }

// Shared is the pool of this process.
var Shared = NewPool(systemMemory)

func systemMemory() (free uint64, known bool) {
	if !memory.AvailableAvailable() {
		return 0, false
	}
	return memory.Available(), true
}

// SmallDevice says whether memory is short by the kind of device: iOS's VPN process, a router.
var SmallDevice = sync.OnceValue(func() bool {
	return runtime.GOOS == "ios" || memory.LimitAvailable() && memory.Limit() <= smallDevice
})

// Pool is what the buffers of many connections may hold together.
type Pool struct {
	source  atomic.Pointer[func() (free, spare uint64, known bool)]
	used    atomic.Int64
	granted atomic.Int64 // of used, what Add took
	room    atomic.Int64
	sure    atomic.Int64 // what room is at least, when there is enough
	tight   atomic.Bool
	tightAt atomic.Uint64
	halved  atomic.Uint32 // how often every size was halved
	calmTo  atomic.Int64  // no growth before, and no halving but when tight
	checked atomic.Int64  // when the memory was looked at last
}

// NewPool is a pool of the free memory source tells. Where it is not known, the pool is large.
func NewPool(source func() (free uint64, known bool)) *Pool {
	p := &Pool{}
	p.room.Store(most)
	p.tightAt.Store(tight)
	p.SetSource(source)
	return p
}

// SetLimit is for a process with a memory limit of its own: read tells how much of it is free, and how
// much of that is to spare, where the process needs some for more than buffers. The buffers may have a
// third of the limit there, when that leaves enough to the rest. A limit of zero goes back to the
// system's memory.
func (p *Pool) SetLimit(limit uint64, read func() (free, spare uint64)) {
	if limit == 0 {
		p.sure.Store(0)
		p.tightAt.Store(tight)
		p.SetSource(nil)
		return
	}
	p.sure.Store(int64(min(limit/3, most)))
	p.tightAt.Store(min(limit/10, tight))
	p.setSource(func() (uint64, uint64, bool) { free, spare := read(); return free, spare, true })
}

// SetSource changes where the free memory is read. Nil is the system's.
func (p *Pool) SetSource(source func() (free uint64, known bool)) {
	if source == nil {
		source = systemMemory
	}
	p.setSource(func() (uint64, uint64, bool) { free, known := source(); return free, free, known })
}

func (p *Pool) setSource(source func() (free, spare uint64, known bool)) {
	p.source.Store(&source)
	p.checked.Store(0)
}

// Used is what is held, or promised to others, from the pool.
func (p *Pool) Used() int64 { return p.used.Load() }

// Room is how much may be.
func (p *Pool) Room() int64 { return p.room.Load() }

// Lasting is how much may be held for longer than now. A process with a limit has more free at its start,
// before anything runs, than it keeps.
func (p *Pool) Lasting() int64 {
	if sure := p.sure.Load(); sure > 0 {
		return min(sure, p.Room())
	}
	return p.Room()
}

// Tight is whether almost no memory is left.
func (p *Pool) Tight() bool { return p.tight.Load() }

// Add takes n bytes of the pool, or gives them back when negative. It is for what was granted to a
// server, which can not be halved.
func (p *Pool) Add(n int64) {
	p.granted.Add(n)
	p.used.Add(n)
}

// overfull says whether the sizes together hold more than they may: what the granted bytes leave, but
// always half. They would give way to downloads that nobody reads otherwise.
func (p *Pool) overfull(used int64) bool { return p.over(used) > 0 }

// over is by how much.
func (p *Pool) over(used int64) int64 {
	granted, room := p.granted.Load(), p.room.Load()
	return used - granted - max(room-granted, room/2)
}

// Check looks at the free memory when that is due. It is called while data moves.
func (p *Pool) Check() {
	now := now()
	last := p.checked.Load()
	if last != 0 && now-last < int64(checkEvery) || !p.checked.CompareAndSwap(last, now) {
		return
	}
	free, spare, known := (*p.source.Load())()
	if !known {
		p.room.Store(most)
		p.tight.Store(false)
		return
	}
	used := p.used.Load()
	// what the buffers hold was free before them
	all := int64(min(spare, 1<<40)) + used
	room := min(most, max(all/share, min(p.sure.Load(), all*5/8)))
	if last != 0 {
		// the garbage collector makes the free memory go up and down
		room = (p.room.Load()*3 + room) / 4
	}
	p.room.Store(room)
	isTight := free < p.tightAt.Load()
	p.tight.Store(isTight)
	switch {
	case isTight:
		p.halved.Add(32)
	case p.over(used) > room/4 && now >= p.calmTo.Load():
		// Once in a while only: what the buffers hold counts until it is sent. And not for a little: what
		// they hold goes up and down by itself, and with all of them halved half of the pool lay idle.
		p.halved.Add(1)
	default:
		return
	}
	p.calmTo.Store(now + int64(calm))
}

// grow takes n bytes more, if the pool has them and was not halved just now.
func (p *Pool) grow(n int64) bool {
	if now() < p.calmTo.Load() {
		return false
	}
	if p.overfull(p.used.Add(n)) {
		p.used.Add(-n)
		return false
	}
	return true
}

// Size is the size of one connection's buffer. Any goroutine may call it.
type Size struct {
	pool   *Pool
	least  int32
	most   int32
	copies int64
	worth  time.Duration

	access sync.Mutex
	limit  int32
	fill   int32         // how much of limit is used, by what went out lately
	busy   time.Duration // of worth, how long the copies besides the first are held
	halved uint32        // of the pool's, how many limit has seen
	held   int64         // of the pool
	closed bool
}

// NewSize is a size of up to most bytes, for a connection that holds copies of such buffers at once
// and has no use for one that takes worth to send: see Worth.
func (p *Pool) NewSize(most int32, copies int, worth time.Duration) *Size {
	p.Check() // before the first look at the memory there seems to be plenty
	most, copies = max(most, 1), max(copies, 1)
	s := &Size{pool: p, least: min(Least, most), most: most, copies: int64(copies), worth: max(worth, 1), halved: p.halved.Load()}
	s.restart()
	return s
}

// restart is the size of a connection that has nothing in its buffer.
func (s *Size) restart() {
	s.limit, s.busy = s.least, 0
	first := min(First, s.most)
	if s.pool.used.Load()+int64(first)*s.copies <= s.pool.room.Load()/2 {
		s.limit = first
	}
}

// Limit is how much the buffer may hold now. It is called while something is put in, and takes the
// connection's share of the pool.
func (s *Size) Limit() int32 {
	s.access.Lock()
	defer s.access.Unlock()
	s.begin()
	return s.follow()
}

// begin takes the share of a connection that had none: a new one, or one that rested.
func (s *Size) begin() {
	if s.held == 0 && !s.closed {
		s.halved = s.pool.halved.Load()
		s.restart()
		s.fill = s.limit
		s.take(s.share())
	}
}

// share is what the connection takes of the pool: one buffer as full as it was lately, and the others
// for the part of the time they are there. A slow app may fill a large buffer, but does not, and on a
// fast network one is gone before the next is full: neither may keep the pool from those in need.
func (s *Size) share() int64 {
	fill := int64(min(s.fill, s.limit))
	return fill + fill*(s.copies-1)*int64(s.busy)/int64(s.worth)
}

// follow applies the halvings since the last call: nobody has to go through all connections.
func (s *Size) follow() int32 {
	if halved := s.pool.halved.Load(); halved != s.halved {
		s.limit = max(s.least, s.limit>>min(halved-s.halved, 31))
		s.halved = halved
		s.hold()
	}
	return s.limit
}

// hold makes the pool's count that of the limit, for a size in use.
func (s *Size) hold() {
	if s.held != 0 {
		s.take(s.share())
	}
}

func (s *Size) take(n int64) {
	s.pool.used.Add(n - s.held)
	s.held = n
}

// Sent tells that size bytes went out in took, and whether that was a full buffer. A full one that went out
// faster than worth held the connection back: the next may be twice as large. One that took four
// times as long is twice as large as it has to be, or more.
func (s *Size) Sent(size int32, full bool, took time.Duration) {
	s.pool.Check()
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return
	}
	s.begin()
	limit := s.follow()
	// it follows a slower network at once, and a faster one slowly
	s.busy = max(min(took, s.worth), s.busy*3/4)
	s.fill = max(size, s.fill-s.fill/4)
	s.take(s.share())
	switch {
	case !full:
	case took > 4*s.worth && limit > s.least:
		s.limit = max(s.least, limit/2)
		s.take(s.share())
	case took < s.worth && limit < s.most:
		fill := s.fill
		s.limit = limit + min(limit, s.most-limit)
		s.fill = s.limit
		if by := s.share() - s.held; s.pool.grow(by) {
			s.held += by
		} else {
			s.limit, s.fill = limit, fill
		}
	}
}

// Rest tells that the connection has nothing to send. It starts again with the next Limit.
func (s *Size) Rest() {
	s.access.Lock()
	defer s.access.Unlock()
	s.take(0)
}

// Close gives back what the connection has, for good.
func (s *Size) Close() {
	s.access.Lock()
	defer s.access.Unlock()
	s.closed = true
	s.take(0)
	s.limit = s.least
}
