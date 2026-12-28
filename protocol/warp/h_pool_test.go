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

// A hot reload starts the new endpoint before it closes the old one, which has the same name and the same device: what
// the old one gives back when it closes is not the new one's.
func TestH_WARPReplacedEndpointKeepsItsDevice(t *testing.T) {
	cache := &hFakeCacheFile{store: map[string]*adapter.SavedBinary{}}
	ctx := service.ContextWith[adapter.CacheFile](hTestContext(t), cache)
	old := loadWARPProfiles(ctx, hLogger(), "warp-a")
	device := &warpProfile{Kind: kindMASQUE, ID: "one", Token: "token"}
	old.add(device)
	replacement := loadWARPProfiles(ctx, hLogger(), "warp-a")
	require.Same(t, device, replacement.usable(kindMASQUE))
	require.Same(t, device, old.usable(kindMASQUE), "asked once more on its way out")
	old.release()

	other := loadWARPProfiles(ctx, hLogger(), "warp-b")
	require.Nil(t, other.usable(kindMASQUE), "taken while the replacement runs on it")
	require.Same(t, device, replacement.usable(kindMASQUE))
	old.usable(kindMASQUE) // what still runs of the old one takes nothing any more
	replacement.release()
	require.Same(t, device, other.usable(kindMASQUE), "free once nobody has it")
}
