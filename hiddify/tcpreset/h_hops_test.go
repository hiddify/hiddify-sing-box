//go:build linux

package tcpreset

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

// server returns a probe for a server at distance that loses the connections lose
// says, by TTL and how many had that TTL before.
func server(distance int, lose func(ttl, nth int) bool) func(ctx context.Context, ttl int) bool {
	var access sync.Mutex
	seen := map[int]int{}
	return func(ctx context.Context, ttl int) bool {
		access.Lock()
		nth := seen[ttl]
		seen[ttl]++
		access.Unlock()
		if ttl < distance || lose != nil && lose(ttl, nth) {
			<-ctx.Done()
			return false
		}
		select {
		case <-ctx.Done():
			return false
		case <-time.After(100 * time.Millisecond):
			return true
		}
	}
}

func TestH_SearchHops(t *testing.T) {
	for distance := 1; distance <= maxHops+2; distance++ {
		even := (distance + 1) / 2 * 2
		for name, lose := range map[string]func(ttl, nth int) bool{
			"none":           nil,
			"lowest even":    func(ttl, nth int) bool { return ttl == even && nth == 0 },
			"two even":       func(ttl, nth int) bool { return ttl <= even+2 && ttl%2 == 0 && nth == 0 },
			"first round":    func(ttl, nth int) bool { return ttl%2 == 0 && nth == 0 },
			"second round":   func(ttl, nth int) bool { return (ttl == distance || ttl == even) && nth == 1 },
			"one of each":    func(ttl, nth int) bool { return ttl%2 != nth%2 },
			"all after once": func(ttl, nth int) bool { return nth > 0 },
		} {
			synctest.Test(t, func(t *testing.T) {
				got, err := searchHops(t.Context(), server(distance, lose))
				switch {
				case distance < minHops-1 || distance > maxHops:
					if err == nil {
						t.Error(distance, " ", name, ": should fail, got ", got)
					}
				case distance == minHops-1:
				case err != nil:
					t.Error(distance, " ", name, ": ", err)
				case got < distance || got > distance+1 || name != "all after once" && got != distance:
					t.Error(distance, " ", name, ": got ", got)
				}
			})
		}
	}
}

func testHops() *hops { return &hops{mu: make(chan struct{}, 1)} }

func TestH_HopsLifetime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		distance, down, searches := 12, false, 0
		h := testHops()
		get := func() (int, error) {
			first := true
			var access sync.Mutex
			probe := server(distance, func(int, int) bool { return down })
			return h.get(t.Context(), func(ctx context.Context, ttl int) bool {
				access.Lock()
				if first {
					first = false
					searches++
				}
				access.Unlock()
				return probe(ctx, ttl)
			})
		}
		expect := func(what string, hops, count int) {
			t.Helper()
			if got, err := get(); got != hops || searches != count || (err == nil) != (hops != 0) {
				t.Error(what, ": ", got, " ", err, ", searches ", searches)
			}
		}
		down = true
		expect("down", 0, 1)
		expect("down, at once", 0, 1)
		down = false
		time.Sleep(hopsRetry)
		expect("up", 12, 2)
		expect("known", 12, 2)
		distance = 15
		h.renew()
		expect("renewed too soon", 12, 2)
		time.Sleep(hopsRenew + time.Second)
		h.renew()
		expect("renewed", 15, 3)
		time.Sleep(hopsLifetime)
		down = true
		expect("keeps the last known", 15, 4)
		down = false
		time.Sleep(hopsRetry)
		expect("measured again", 15, 5)
	})
}

func TestH_HopsCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := testHops()
		probe := server(12, nil)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Millisecond)
		defer cancel()
		waiting := make(chan error)
		for range 2 {
			go func() {
				_, err := h.get(ctx, probe)
				waiting <- err
			}()
		}
		for range 2 {
			if err := <-waiting; !errors.Is(err, context.DeadlineExceeded) {
				t.Error(err)
			}
		}
		if got, err := h.get(t.Context(), probe); got != 12 {
			t.Error(got, " ", err)
		}
	})
}
