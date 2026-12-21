package route

import (
	"time"

	"github.com/sagernet/sing-box/common/process"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/contrab/freelru"
	"github.com/sagernet/sing/contrab/maphash"
)

// processFinder is the process searcher and its cache. A hot reload can create them while
// connections are routed, so the router publishes them together through one atomic pointer: a
// connection that sees the searcher sees its cache too.
type processFinder struct {
	searcher process.Searcher
	cache    *freelru.Cache[processCacheKey, processCacheEntry]
}

func newProcessFinder(searcher process.Searcher) *processFinder {
	cache := common.Must1(freelru.New[processCacheKey, processCacheEntry](256, maphash.NewHasher[processCacheKey]().Hash32, true))
	cache.SetLifetime(200 * time.Millisecond)
	return &processFinder{searcher: searcher, cache: cache}
}

// raiseFindProcessLevel raises the level hot reloaded rules need to level, never lowering it.
func (r *Router) raiseFindProcessLevel(level process.FindLevel) {
	for {
		current := r.reloadFindProcessLevel.Load()
		if process.FindLevel(current) >= level || r.reloadFindProcessLevel.CompareAndSwap(current, uint32(level)) {
			return
		}
	}
}

// HasProcessSearcher reports whether the router has a process searcher, for tests.
func (r *Router) HasProcessSearcher() bool {
	return r.processFinder.Load() != nil
}
