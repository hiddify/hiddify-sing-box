package decoy222

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

func ttlDrop(n int) decoyDrop { return decoyDrop{kind: dropTTL, ttl: n} }

func fakeHop(hop int, calls *atomic.Int32) func() int {
	return func() int {
		calls.Add(1)
		return hop
	}
}

func TestH_DecoyTTLSingleFlight(t *testing.T) {
	c := newTTLCache()
	var calls atomic.Int32
	measure := func() int {
		calls.Add(1)
		time.Sleep(50 * time.Millisecond)
		return 19
	}
	var wg sync.WaitGroup
	got := make([]int, 10)
	for i := range got {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got[i] = c.decoyTTL("k", measure)
		}()
	}
	wg.Wait()
	if calls.Load() != 1 {
		t.Fatalf("measured %d times", calls.Load())
	}
	for i, ttl := range got {
		if ttl != 10 {
			t.Fatalf("caller %d got %d", i, ttl)
		}
	}
	c = newTTLCache()
	c.wait = 10 * time.Millisecond
	go c.decoyTTL("k", measure)
	time.Sleep(5 * time.Millisecond)
	if ttl := c.decoyTTL("k", measure); ttl != 0 {
		t.Fatalf("a waiter past c.wait must give up, got %d", ttl)
	}
}

func TestH_DecoyTTLTooNearOrUnknown(t *testing.T) {
	var calls atomic.Int32
	for _, hop := range []int{3, 0} {
		if got := newTTLCache().decoyTTL("k", fakeHop(hop, &calls)); got != 0 {
			t.Fatalf("hop %d: got %d, want 0", hop, got)
		}
	}
}

func TestH_DecoyTTLReachedStepsDown(t *testing.T) {
	c := newTTLCache()
	var calls atomic.Int32
	measure := fakeHop(23, &calls)
	if got := c.decoyTTL("k", measure); got != 10 {
		t.Fatalf("got %d", got)
	}
	c.reached("k", ttlDrop(10))
	c.reached("k", ttlDrop(10))
	if got := c.decoyTTL("k", measure); got != 8 || calls.Load() != 2 {
		t.Fatalf("a path of 10 hops at most must lower the TTL once and be measured again: got %d, measured %d times", got, calls.Load())
	}
	c.reached("k", ttlDrop(8))
	if got := c.decoyTTL("k", fakeHop(7, &calls)); got != 5 {
		t.Fatalf("a shorter path measured counts: got %d", got)
	}
	for c.m["k"].ttl() > 0 {
		c.reached("k", ttlDrop(c.m["k"].ttl()))
	}
	if got := c.decoyTTL("k", measure); got != 0 || calls.Load() != 4 {
		t.Fatalf("hop %d: got %d, measured %d times", c.m["k"].hop, got, calls.Load())
	}
}

func TestH_DecoyTTLFailsInvalidate(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	measure := fakeHop(12, &calls)
	c.decoyTTL("k", measure)
	c.failed("k", ttlDrop(c.m["k"].ttl()))
	c.worked("k")
	c.failed("k", ttlDrop(c.m["k"].ttl()))
	if c.decoyTTL("k", measure); calls.Load() != 1 {
		t.Fatalf("a success between two fails must keep the entry, measured %d times", calls.Load())
	}
	c.failed("k", ttlDrop(c.m["k"].ttl()))
	if got := c.decoyTTL("k", measure); got != 10 || calls.Load() != 1 {
		t.Fatalf("two fails in a row must move the TTL, and not re-measure within %v: got %d, measured %d times", ttlRetry, got, calls.Load())
	}
	now = now.Add(ttlRetry + time.Second)
	c.reached("k", ttlDrop(10))
	if got := c.decoyTTL("k", measure); got != 8 || calls.Load() != 2 {
		t.Fatalf("a reach must lower the TTL and re-measure: got %d, measured %d times", got, calls.Load())
	}
	for range ttlFailLimit {
		c.failed("k", ttlDrop(8))
	}
	if got := c.decoyTTL("k", measure); got != 10 || calls.Load() != 3 {
		t.Fatalf("two fails after a reach must go back to the hop measured: got %d, measured %d times", got, calls.Load())
	}
	c.reached("k", ttlDrop(10))
	now = now.Add(ttlLifetime + time.Second)
	if got := c.decoyTTL("k", fakeHop(0, &calls)); got != 8 || calls.Load() != 4 {
		t.Fatalf("a failed re-measure keeps the hop: got %d, measured %d times", got, calls.Load())
	}
	now = now.Add(ttlLifetime + time.Second)
	if got := c.decoyTTL("k", measure); got != 9 || calls.Load() != 5 {
		t.Fatalf("a reach counts for %v: got %d, measured %d times", ttlLifetime, got, calls.Load())
	}
}

func TestH_DecoyTTLExpires(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	c.decoyTTL("k", fakeHop(19, &calls))
	now = now.Add(ttlLifetime)
	c.decoyTTL("k", fakeHop(19, &calls))
	if calls.Load() != 1 {
		t.Fatal("a fresh entry must not be measured again")
	}
	now = now.Add(time.Second)
	c.decoyTTL("k", fakeHop(19, &calls))
	if calls.Load() != 2 {
		t.Fatal("an expired entry must be measured again")
	}
}

func TestH_TTLKeySeparatesNetworks(t *testing.T) {
	remote := &net.TCPAddr{IP: net.IP{1, 2, 3, 4}, Port: 443}
	a := ttlKey(&net.TCPAddr{IP: net.IP{10, 0, 0, 2}, Port: 1000}, remote)
	b := ttlKey(&net.TCPAddr{IP: net.IP{10, 0, 0, 2}, Port: 2000}, remote)
	c := ttlKey(&net.TCPAddr{IP: net.IP{192, 168, 1, 5}, Port: 1000}, remote)
	if a != b || a == c || a != "10.0.0.2>1.2.3.4:443" {
		t.Fatalf("%q %q %q", a, b, c)
	}
}

func TestH_HopIsKnownPerIP(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	first, second := "10.0.0.2>1.2.3.4:443", "10.0.0.2>1.2.3.4:8443"
	if got := c.decoyTTL(first, fakeHop(12, &calls)); got != 9 || calls.Load() != 1 {
		t.Fatalf("first port: TTL %d, measured %d times", got, calls.Load())
	}
	now = now.Add(time.Hour)
	if got := c.decoyTTL(second, fakeHop(8, &calls)); got != 9 || calls.Load() != 1 {
		t.Fatalf("another port of the IP starts from the measured hop without probing: TTL %d, measured %d times", got, calls.Load())
	}
	if a, b := c.m[first].until, c.m[second].until; a != b {
		t.Fatalf("the hop of one IP must be valid equally long for both ports: until %v and %v", a, b)
	}
	for _, key := range []string{"10.0.0.2>1.2.3.5:443", "192.168.1.5>1.2.3.4:443", "10.0.0.2>[2001:db8::1]:443", "10.0.0.2>[2001:db8::2]:443"} {
		n := calls.Load()
		if c.decoyTTL(key, fakeHop(19, &calls)); calls.Load() != n+1 {
			t.Fatalf("%s must be measured", key)
		}
	}
	n := calls.Load()
	c.reached(second, ttlDrop(9))
	if a, b := c.m[first].ttl(), c.m[second].ttl(); a != 9 || b != 7 {
		t.Fatalf("after a reach on the guessed port: first %d, second %d", a, b)
	}
	if c.hops[hopKeyOf(second)].hop != 0 {
		t.Fatal("a reach must take the hop of the IP away from the next port")
	}
	now = now.Add(time.Second)
	if got := c.decoyTTL(second, fakeHop(8, &calls)); got != 6 || calls.Load() != n+1 || c.m[second].guessed {
		t.Fatalf("a wrong guess must be measured on the next dial: TTL %d, measured %d more times", got, calls.Load()-n)
	}
	if got := c.m[first].ttl(); got != 9 {
		t.Fatalf("the first port changed to %d", got)
	}
}

func TestH_AutoGivesUpAFailingDrop(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	measure := fakeHop(19, &calls)
	for round := 0; round < ttlStrikeLimit; round++ {
		if !c.works("k", dropTTL) {
			t.Fatalf("the ttl drop was given up after %d rounds", round)
		}
		// a burst on one measurement counts as one round
		ttl := c.decoyTTL("k", measure)
		for range 2 * ttlFailLimit {
			c.failed("k", ttlDrop(ttl))
		}
		now = now.Add(ttlRetry + time.Second)
	}
	if c.works("k", dropTTL) || !c.works("k", dropMD5) {
		t.Fatal("two failed rounds must give the ttl drop up, and only that one")
	}
	for range ttlFailLimit {
		c.failed("k", decoyDrop{kind: dropMD5})
	}
	if c.works("k", dropMD5) || !c.works("k", dropOptions) {
		t.Fatal("a drop without a ttl is given up after one round")
	}
	if c.forgive("k"); !c.works("k", dropTTL) || !c.works("k", dropMD5) {
		t.Fatal("forgive must bring every drop back")
	}
	for range ttlFailLimit {
		c.failed("k", decoyDrop{kind: dropMD5})
	}
	now = now.Add(ttlLifetime)
	if c.decoyTTL("k", measure); !c.works("k", dropMD5) {
		t.Fatal("a drop given up gets another try after ttlLifetime")
	}
}
