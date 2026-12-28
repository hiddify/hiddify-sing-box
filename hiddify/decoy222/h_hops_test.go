package decoy222

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xtls/xray-core/common/net"
)

func ttlDrop(n int) decoyDrop { return decoyDrop{kind: dropTTL, ttl: n} }

func fakeHop(hop int, calls *atomic.Int32) func(int) int {
	return func(int) int {
		calls.Add(1)
		return hop
	}
}

func TestH_DecoyTTLSingleFlight(t *testing.T) {
	c := newTTLCache()
	var calls atomic.Int32
	measure := func(int) int {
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
		if ttl != 17 {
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
	measure := fakeHop(12, &calls)
	if got := c.decoyTTL("k", measure); got != 10 {
		t.Fatalf("got %d", got)
	}
	c.reached("k", ttlDrop(10))
	c.reached("k", ttlDrop(10))
	if got := c.decoyTTL("k", measure); got != 9 {
		t.Fatalf("two reaches with TTL 10 must lower it once: got %d", got)
	}
	for i := 0; i < 6; i++ {
		c.reached("k", ttlDrop(c.m["k"].ttl()))
	}
	if got := c.decoyTTL("k", measure); got != 4 {
		t.Fatalf("margin capped at %d: got %d", ttlMaxMargin, got)
	}
	c.m["k"].hop = 5
	if got := c.decoyTTL("k", measure); got != 0 {
		t.Fatalf("hop 5, margin 8: got %d", got)
	}
	if calls.Load() != 3 {
		t.Fatalf("every dial after a reach must measure again: measured %d times", calls.Load())
	}
}

func TestH_DecoyTTLFailsInvalidate(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	measure := fakeHop(19, &calls)
	c.decoyTTL("k", measure)
	c.failed("k", ttlDrop(c.m["k"].ttl()))
	c.worked("k")
	c.failed("k", ttlDrop(c.m["k"].ttl()))
	if c.decoyTTL("k", measure); calls.Load() != 1 {
		t.Fatalf("a success between two fails must keep the entry, measured %d times", calls.Load())
	}
	c.failed("k", ttlDrop(c.m["k"].ttl()))
	if got := c.decoyTTL("k", measure); got != 18 || calls.Load() != 1 {
		t.Fatalf("two fails in a row must move the TTL, and not re-measure within %v: got %d, measured %d times", ttlRetry, got, calls.Load())
	}
	now = now.Add(ttlRetry + time.Second)
	c.reached("k", ttlDrop(18))
	if got := c.decoyTTL("k", measure); got != 17 || calls.Load() != 2 {
		t.Fatalf("a reach must lower the TTL and re-measure: got %d, measured %d times", got, calls.Load())
	}
	c.reached("k", ttlDrop(17))
	now = now.Add(ttlLifetime + time.Second)
	if got := c.decoyTTL("k", measure); got != 16 || calls.Load() != 3 {
		t.Fatalf("a re-measure keeps the margin a reach raised: got %d, measured %d times", got, calls.Load())
	}
	now = now.Add(ttlLifetime + time.Second)
	if got := c.decoyTTL("k", fakeHop(0, &calls)); got != 16 || calls.Load() != 4 {
		t.Fatalf("a failed re-measure keeps the hop: got %d, measured %d times", got, calls.Load())
	}
	now = now.Add(ttlRetry + time.Second)
	if got := c.decoyTTL("k", fakeHop(12, &calls)); got != 10 || calls.Load() != 5 {
		t.Fatalf("another hop starts with the usual margin: got %d, measured %d times", got, calls.Load())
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

func TestH_NeighbourGuess(t *testing.T) {
	c := newTTLCache()
	now := time.Now()
	c.now = func() time.Time { return now }
	var calls atomic.Int32
	first, second := "10.0.0.2>1.2.3.4:443", "10.0.0.2>1.2.3.9:8443"
	if got := c.decoyTTL(first, fakeHop(19, &calls)); got != 17 || calls.Load() != 1 {
		t.Fatalf("first server: TTL %d, measured %d times", got, calls.Load())
	}
	if got := c.decoyTTL(second, fakeHop(12, &calls)); got != 17 || calls.Load() != 1 {
		t.Fatalf("a neighbour in the /24 starts from the measured hop without probing: TTL %d, measured %d times", got, calls.Load())
	}
	for _, key := range []string{"10.0.0.2>1.2.4.9:443", "192.168.1.5>1.2.3.9:443"} {
		n := calls.Load()
		if c.decoyTTL(key, fakeHop(19, &calls)); calls.Load() != n+1 {
			t.Fatalf("%s must be measured", key)
		}
	}
	n := calls.Load()
	c.reached(second, ttlDrop(17))
	if a, b := c.m[first].ttl(), c.m[second].ttl(); a != 17 || b != 16 {
		t.Fatalf("after a reach on the guessed server: first %d, second %d", a, b)
	}
	if got := c.decoyTTL(second, fakeHop(12, &calls)); got != 10 || calls.Load() != n+1 || c.m[second].guessed {
		t.Fatalf("a wrong guess must be measured on the next dial: TTL %d, measured %d more times", got, calls.Load()-n)
	}
	if got := c.m[first].ttl(); got != 17 {
		t.Fatalf("the first server changed to %d", got)
	}
	var near int
	c.decoyTTL("10.0.0.2>5.6.7.8:443", func(expected int) int { near = expected; return expected })
	if near != 12 {
		t.Fatalf("a server elsewhere starts from the last hop measured: got %d", near)
	}
	_, none := netOf("k")
	if local, network := netOf("a>[2001:db8:1:2::3]:443"); none != "" || local != "a" || network != "a>2001:db8:1::" {
		t.Fatalf("netOf: %q, %q %q", none, local, network)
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
