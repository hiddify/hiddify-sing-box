// Package dynbuf sizes the buffers of many connections by what each needs and by the memory there is.
//
// A buffer of a fixed size is wrong twice: too small for a fast connection, and too large for the
// fifty slow ones that fill it all the same, as an app writes faster than any network sends. On a
// phone's VPN process (50 MB on iOS) or a router that ends the process.
//
// So a Size works like TCP's window. It starts at Least and doubles while the buffer is what holds
// the connection back. All sizes share a Pool, a part of the memory that is free now: when they
// hold more than that, every one of them is halved. A connection that rests gives its share back.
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
	// Least is what a buffer starts with, and the least it is halved to.
	Least = 64 << 10
	// Worth is how long a buffer should take to send, where nothing else says so. One that lasts
	// longer is not what holds the connection back: more would only wait in it.
	Worth = 30 * time.Millisecond
	// RestAfter is how long nothing must be sent for a connection to give its share back.
	RestAfter = time.Second

	// share is the part of the free memory, 1/share, that the buffers may hold together; most is the
	// limit where there is plenty.
	share = 2
	most  = 64 << 20
	// tight is so little free memory that every buffer goes back to Least at once.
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
	source  atomic.Pointer[func() (uint64, bool)]
	used    atomic.Int64
	room    atomic.Int64
	sure    atomic.Int64 // what room is at least
	tight   atomic.Bool
	halved  atomic.Uint32 // how often every size was halved
	calmTo  atomic.Int64  // no growth before, and no halving but when tight
	checked atomic.Int64  // when the memory was looked at last
}

// NewPool is a pool of the free memory source tells. Where it is not known, the pool is large.
func NewPool(source func() (free uint64, known bool)) *Pool {
	p := &Pool{}
	p.room.Store(most)
	p.SetSource(source)
	return p
}

// SetLimit is for a process with a memory limit of its own: used tells how much of it is in use. A
// third of it is always for the buffers, until it gets tight: what the rest of the process needs is
// known there, and must not make downloads slow. A limit of zero goes back to the system's memory.
func (p *Pool) SetLimit(limit uint64, used func() uint64) {
	if limit == 0 {
		p.sure.Store(0)
		p.SetSource(nil)
		return
	}
	p.sure.Store(int64(min(limit/3, most)))
	p.SetSource(func() (uint64, bool) { return limit - min(limit, used()), true })
}

// SetSource changes where the free memory is read. Nil is the system's.
func (p *Pool) SetSource(source func() (free uint64, known bool)) {
	if source == nil {
		source = systemMemory
	}
	p.source.Store(&source)
	p.checked.Store(0)
}

// Used is what is held, or promised to others, from the pool.
func (p *Pool) Used() int64 { return p.used.Load() }

// Room is how much may be.
func (p *Pool) Room() int64 { return p.room.Load() }

// Tight is whether almost no memory is left.
func (p *Pool) Tight() bool { return p.tight.Load() }

// Add takes n bytes of the pool, or gives them back when negative.
func (p *Pool) Add(n int64) { p.used.Add(n) }

// Check looks at the free memory when that is due. It is called while data moves.
func (p *Pool) Check() {
	now := now()
	last := p.checked.Load()
	if last != 0 && now-last < int64(checkEvery) || !p.checked.CompareAndSwap(last, now) {
		return
	}
	free, known := (*p.source.Load())()
	if !known {
		p.room.Store(most)
		p.tight.Store(false)
		return
	}
	used := p.used.Load()
	// what the buffers hold was free before them
	room := min(most, (int64(min(free, 1<<40))+used)/share)
	if last != 0 {
		// the garbage collector makes the free memory go up and down
		room = (p.room.Load()*3 + room) / 4
	}
	room = max(room, p.sure.Load())
	p.room.Store(room)
	p.tight.Store(free < tight)
	switch {
	case free < tight:
		p.halved.Add(32)
	case used > room && now >= p.calmTo.Load():
		// once in a while only: what the buffers hold counts until it is sent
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
	if p.used.Add(n) > p.room.Load() {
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
	halved uint32 // of the pool's, how many limit has seen
	held   int64  // of the pool
	closed bool
}

// NewSize is a size of up to most bytes, for a connection that holds copies of such buffers at once
// and has no use for one that takes worth to send: see Worth.
func (p *Pool) NewSize(most int32, copies int, worth time.Duration) *Size {
	most, copies = max(most, 1), max(copies, 1)
	least := min(Least, most)
	return &Size{pool: p, least: least, most: most, copies: int64(copies), worth: worth, limit: least, halved: p.halved.Load()}
}

// Limit is how much the buffer may hold now.
func (s *Size) Limit() int32 {
	s.access.Lock()
	defer s.access.Unlock()
	return s.follow()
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
		s.take(int64(s.limit) * s.copies)
	}
}

func (s *Size) take(n int64) {
	s.pool.Add(n - s.held)
	s.held = n
}

// Sent tells that a buffer went out in took, and whether it was full. A full one that went out
// faster than worth held the connection back: the next may be twice as large.
func (s *Size) Sent(full bool, took time.Duration) {
	s.pool.Check()
	s.access.Lock()
	defer s.access.Unlock()
	if s.closed {
		return
	}
	limit := s.follow()
	if s.held == 0 {
		s.take(int64(limit) * s.copies)
	}
	if !full || took >= s.worth || limit >= s.most {
		return
	}
	by := min(limit, s.most-limit)
	if s.pool.grow(int64(by) * s.copies) {
		s.held += int64(by) * s.copies
		s.limit += by
	}
}

// Rest tells that the connection has nothing to send. It starts at Least again.
func (s *Size) Rest() {
	s.access.Lock()
	defer s.access.Unlock()
	s.take(0)
	s.limit = s.least
}

// Close gives back what the connection has, for good.
func (s *Size) Close() {
	s.access.Lock()
	defer s.access.Unlock()
	s.closed = true
	s.take(0)
	s.limit = s.least
}
