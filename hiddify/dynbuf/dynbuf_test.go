package dynbuf

import (
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type device struct{ free atomic.Int64 }

func pool(free int64) (*Pool, *device) {
	d := &device{}
	d.free.Store(free)
	return NewPool(func() (uint64, bool) { return uint64(d.free.Load()), true }), d
}

// due makes the next Check look, and ends the calm after a halving.
func (p *Pool) due() {
	p.checked.Store(1 - int64(checkEvery))
	p.calmTo.Store(0)
}

func TestGrowsOnlyWhileItHoldsBack(t *testing.T) {
	p, _ := pool(1 << 30)
	s := p.NewSize(1000000, 2, Worth)
	require.EqualValues(t, First, s.Limit())
	s.Sent(s.Limit(), true, Worth) // a slow network: more would only wait
	s.Sent(s.Limit()/2, false, 0)  // a slow app
	require.EqualValues(t, First, s.Limit())
	for range 20 {
		s.Sent(s.Limit(), true, 0)
	}
	require.EqualValues(t, 1000000, s.Limit())
	require.Less(t, p.Used(), int64(1100000), "the second copy is gone at once")
	s.Sent(s.Limit(), true, Worth)
	require.EqualValues(t, 2000000, p.Used(), "both copies are there all the time")
	s.Rest()
	require.Zero(t, p.Used())
	require.EqualValues(t, First, s.Limit())
	require.NotZero(t, p.Used())
	s.Close()
	s.Limit()
	require.Zero(t, p.Used())
}

// On a slow network a large buffer only makes what comes after it wait.
func TestShrinksOnASlowNetwork(t *testing.T) {
	p, _ := pool(1 << 30)
	s := p.NewSize(1<<20, 2, Worth)
	for range 5 {
		s.Sent(s.Limit(), true, 0)
	}
	require.EqualValues(t, 1<<20, s.Limit())
	s.Sent(s.Limit(), true, 4*Worth)
	require.EqualValues(t, 1<<20, s.Limit())
	for range 10 {
		s.Sent(s.Limit(), true, 5*Worth)
	}
	require.EqualValues(t, Least, s.Limit())
	require.EqualValues(t, 2*Least, p.Used())
	s.Close()
}

// Connections of slow apps, whatever they may hold, leave the pool to the fast ones.
func TestSlowAppsTakeNothing(t *testing.T) {
	p, _ := pool(8 << 20) // 4 MB for the buffers
	var slow []*Size
	for range 100 {
		s := p.NewSize(1<<20, 2, Worth)
		slow = append(slow, s)
		for range 30 {
			s.Limit()
			s.Sent(500, false, 0)
		}
	}
	require.Less(t, p.Used(), int64(200<<10))
	fast := p.NewSize(1<<20, 2, Worth)
	for range 10 {
		p.calmTo.Store(0)
		fast.Sent(fast.Limit(), true, 0)
	}
	require.EqualValues(t, 1<<20, fast.Limit())
	for _, s := range append(slow, fast) {
		s.Close()
	}
	require.Zero(t, p.Used())
}

// Granted windows can not be halved. They leave the sizes half, and do not get them halved.
func TestWindowsLeaveHalf(t *testing.T) {
	p, _ := pool(8 << 20)
	p.Add(16 << 20) // more than the room of 12 MB
	p.Check()
	var sizes []*Size
	for range 8 {
		s := p.NewSize(1<<20, 2, Worth)
		for range 10 {
			s.Sent(s.Limit(), true, 0)
			p.due()
			p.Check()
		}
		sizes = append(sizes, s)
	}
	require.EqualValues(t, 1<<20, sizes[0].Limit())
	require.LessOrEqual(t, p.Used()-p.granted.Load(), p.Room()/2+Least)
	require.Greater(t, p.Used()-p.granted.Load(), p.Room()/3)
	for _, s := range sizes {
		s.Close()
	}
	p.Add(-p.Used())
}

// What buffers hold goes up and down by itself: halving all of them for a little more than the room left
// half of it idle.
func TestALittleOverIsFine(t *testing.T) {
	p, _ := pool(1 << 30)
	p.Check()
	a := p.NewSize(1<<20, 1, Worth)
	a.Limit()
	for used, halved := range map[int64]uint32{p.Room() * 9 / 8: 0, p.Room() * 3 / 2: 1} {
		p.halved.Store(0)
		p.used.Add(used - p.used.Load())
		p.checked.Store(1) // no look at the memory in between
		p.SetSource(func() (uint64, bool) { return uint64(2*most + p.Room()), true })
		p.calmTo.Store(0)
		p.Check()
		require.Equal(t, halved, p.halved.Load(), used)
	}
}

// At its start a process has more free than it keeps.
func TestLasting(t *testing.T) {
	p, _ := pool(64 << 20)
	p.Check()
	require.Equal(t, p.Room(), p.Lasting())
	p.SetLimit(24<<20, func() (uint64, uint64) { return 24 << 20, 24 << 20 })
	p.due()
	p.Check()
	require.Greater(t, p.Room(), int64(8<<20))
	require.EqualValues(t, 8<<20, p.Lasting())
}

// Many that start at once get the small size, and one that starts later the large one again.
func TestStartsSmallAmongMany(t *testing.T) {
	p, _ := pool(8 << 20) // 4 MB for the buffers
	var sizes []*Size
	for range 20 {
		s := p.NewSize(1<<20, 2, Worth)
		s.Limit()
		sizes = append(sizes, s)
	}
	require.EqualValues(t, First, sizes[0].Limit())
	require.EqualValues(t, Least, sizes[19].Limit())
	require.LessOrEqual(t, p.Used(), p.Room())
	for _, s := range sizes {
		s.Close()
	}
	s := p.NewSize(1<<20, 2, Worth)
	require.EqualValues(t, First, s.Limit())
	s.Close()
}

func TestSmallerThanLeast(t *testing.T) {
	p, _ := pool(0)
	s := p.NewSize(4096, 2, Worth)
	s.Sent(s.Limit(), true, 0)
	require.EqualValues(t, 4096, s.Limit())
	s.Close()
	require.Zero(t, p.Used())
}

// Fifty connections together stay within the pool, and each keeps the least.
func TestShareThePool(t *testing.T) {
	p, _ := pool(20 << 20) // 10 MB for the buffers
	sizes := make([]*Size, 50)
	for i := range sizes {
		sizes[i] = p.NewSize(1<<20, 2, Worth)
	}
	for range 10 {
		for _, s := range sizes {
			s.Sent(s.Limit(), true, Worth-1)
		}
	}
	// the least is always given, so the last ones may pass the room until the next look
	require.LessOrEqual(t, p.Used(), p.Room()+50*2*Least)
	p.due()
	p.Check()
	for _, s := range sizes {
		s.Limit()
	}
	require.LessOrEqual(t, p.Used(), p.Room()*5/4, "a little more is not worth halving all")
	require.Greater(t, p.Used(), p.Room()/3)
	for _, s := range sizes[1:] {
		s.Close()
	}
	p.due()
	p.Check()
	for range 10 {
		p.calmTo.Store(0)
		sizes[0].Sent(sizes[0].Limit(), true, Worth-1)
	}
	require.EqualValues(t, 1<<20, sizes[0].Limit(), "alone, it may have all it needs")
	sizes[0].Close()
	require.Zero(t, p.Used())
}

func TestHalvesAllWhenMemoryIsShort(t *testing.T) {
	p, d := pool(300 << 20)
	a, b := p.NewSize(1<<20, 8, Worth), p.NewSize(1<<20, 8, Worth)
	for range 5 {
		a.Sent(a.Limit(), true, Worth-1)
		b.Sent(b.Limit(), true, Worth-1)
	}
	require.EqualValues(t, 1<<20, a.Limit())
	d.free.Store(6 << 20) // room falls well below the 16 MB in use, over a few looks
	halved := p.halved.Load()
	for range 100 {
		if p.halved.Load() != halved {
			break
		}
		p.due()
		p.Check()
	}
	for range 5 {
		p.checked.Store(1 - int64(checkEvery))
		p.Check()
	}
	require.Equal(t, halved+1, p.halved.Load(), "not again before the first had an effect")
	require.EqualValues(t, 1<<19, a.Limit())
	require.EqualValues(t, 1<<19, b.Limit(), "it did not have to send for it")
	require.InDelta(t, 8<<20, p.Used(), 200)
	a.Sent(a.Limit(), true, Worth-1)
	require.EqualValues(t, 1<<19, a.Limit(), "no growth right after")

	d.free.Store(tight - 1)
	p.due()
	p.Check()
	require.True(t, p.Tight())
	require.EqualValues(t, Least, a.Limit())
	require.EqualValues(t, Least, b.Limit())

	d.free.Store(300 << 20)
	for range 10 {
		p.due()
		a.Sent(a.Limit(), true, Worth-1)
	}
	require.EqualValues(t, 1<<20, a.Limit(), "it grows again")
	require.False(t, p.Tight())
}

func TestCountsStayRight(t *testing.T) {
	p, d := pool(20 << 20)
	var group sync.WaitGroup
	for i := range 16 {
		group.Go(func() {
			s := p.NewSize(1<<20, 2, Worth)
			for n := range 2000 {
				s.Sent(s.Limit(), true, 0)
				s.Limit()
				if n%97 == i {
					s.Rest()
					d.free.Store(int64(4+n%40) << 20)
					p.checked.Store(1 - int64(checkEvery))
				}
			}
			s.Close()
			s.Sent(s.Limit(), true, 0) // late: must not take anything again
		})
	}
	group.Wait()
	require.Zero(t, p.Used())
}

// Many connections that grow, rest, close and are called late, all at once, while the memory comes
// and goes: every size stays within its bounds, the pool never goes below zero and ends at zero.
func TestManyInParallel(t *testing.T) {
	p, d := pool(100 << 20)
	stop := make(chan struct{})
	var watch, group sync.WaitGroup
	watch.Go(func() {
		random := rand.New(rand.NewPCG(1, 2))
		for {
			select {
			case <-stop:
				return
			default:
			}
			d.free.Store(random.Int64N(200 << 20))
			p.due()
			if random.IntN(50) == 0 {
				p.SetSource(func() (uint64, bool) { return uint64(d.free.Load()), true })
			}
			if used := p.Used(); used < 0 {
				t.Errorf("%d bytes used", used)
				return
			}
		}
	})
	for i := range 300 {
		group.Go(func() {
			random := rand.New(rand.NewPCG(3, uint64(i)))
			for range 5 {
				most := random.Int32N(2 << 20)
				s := p.NewSize(most, random.IntN(4), Worth)
				var users sync.WaitGroup
				for u := range 3 { // the writer, the sender and the one that closes
					random := rand.New(rand.NewPCG(uint64(u), uint64(i)))
					users.Go(func() {
						for range 200 {
							switch random.IntN(20) {
							case 0:
								s.Rest()
							case 1:
								if u == 2 {
									s.Close()
								}
							case 2, 3, 4, 5:
								if limit := s.Limit(); limit < s.least || limit > s.most {
									t.Errorf("limit %d of %d to %d", limit, s.least, s.most)
								}
							default:
								s.Sent(random.Int32N(2<<20), random.IntN(4) != 0, time.Duration(random.Int64N(int64(2*Worth))))
							}
						}
					})
				}
				users.Wait()
				s.Close()
			}
		})
	}
	group.Wait()
	close(stop)
	watch.Wait()
	require.Zero(t, p.Used())
}

// In a process with a limit a third is for the buffers, but not more than the rest leaves.
func TestLimitOfTheProcess(t *testing.T) {
	var free atomic.Uint64
	free.Store(24 << 20)
	p, _ := pool(1 << 30)
	p.SetLimit(42<<20, func() (uint64, uint64) { return free.Load(), free.Load() })
	look := func() {
		for range 40 {
			p.due()
			p.Check()
		}
	}
	look()
	require.InDelta(t, 14<<20, p.Room(), 4096)
	free.Store(8 << 20)
	look()
	require.InDelta(t, 5<<20, p.Room(), 4096)
	s := p.NewSize(1<<20, 2, Worth)
	s.Limit()
	free.Store(0)
	p.due()
	p.Check()
	require.True(t, p.Tight())
	require.EqualValues(t, Least, s.Limit())
	p.SetLimit(0, nil)
	require.Zero(t, p.sure.Load())
	s.Close()
}

func TestUnknownMemory(t *testing.T) {
	p := NewPool(func() (uint64, bool) { return 0, false })
	s := p.NewSize(1<<20, 2, Worth)
	for range 5 {
		s.Sent(s.Limit(), true, 0)
	}
	require.EqualValues(t, 1<<20, s.Limit())
	s.Close()
}

func BenchmarkSystemMemory(b *testing.B) {
	for b.Loop() {
		systemMemory()
	}
}

func BenchmarkSent(b *testing.B) {
	s := NewPool(systemMemory).NewSize(1<<20, 2, Worth)
	for b.Loop() {
		s.Sent(s.Limit(), true, 0)
	}
}

func BenchmarkSentParallel(b *testing.B) {
	p := NewPool(systemMemory)
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		s := p.NewSize(1<<20, 2, Worth)
		defer s.Close()
		for pb.Next() {
			s.Limit()
			s.Sent(s.Limit(), true, 0)
		}
	})
}
