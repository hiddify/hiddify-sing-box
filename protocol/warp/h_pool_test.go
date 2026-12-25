package warp

import (
	"runtime"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

// The pool belongs to the box: the endpoints of one share it, and it goes when the box does.
func TestH_WARPPoolGoesWithItsBox(t *testing.T) {
	gone := make(chan struct{})
	func() {
		cache := &hFakeCacheFile{store: map[string]*adapter.SavedBinary{}}
		ctx := service.ContextWith[adapter.CacheFile](hTestContext(t), cache)
		first := loadWARPProfiles(ctx, hLogger(), "warp-a")
		require.Same(t, first.pool, loadWARPProfiles(ctx, hLogger(), "warp-b").pool)
		runtime.AddCleanup(first.pool, func(done chan struct{}) { close(done) }, gone)
	}()
	require.Eventually(t, func() bool {
		runtime.GC()
		select {
		case <-gone:
			return true
		default:
			return false
		}
	}, 5*time.Second, 10*time.Millisecond, "a stopped box stays in memory")
	// without a cache file the devices are kept for the next box of this process
	require.Same(t, poolFor(hTestContext(t)), poolFor(hTestContext(t)))
}
