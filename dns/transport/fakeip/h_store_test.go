package fakeip

// Adapted from reF1nd/sing-box 08fc1d8a (flushing the FakeIP cache).

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/experimental/cachefile"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

// Reset must clear the store it is using (memory by default) and restart allocation.
func TestH_StoreResetClearsMemoryStorage(t *testing.T) {
	t.Parallel()

	store, err := NewStore(context.Background(), logger.NOP(), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("fc00::/18"))
	require.NoError(t, err)
	require.NoError(t, store.Start())

	address4, err := store.Create("a.example.com", false)
	require.NoError(t, err)
	address6, err := store.Create("a.example.com", true)
	require.NoError(t, err)
	_, err = store.Create("b.example.com", false)
	require.NoError(t, err)

	require.NoError(t, store.Reset())

	_, loaded := store.Lookup(address4)
	require.False(t, loaded)
	_, loaded = store.Lookup(address6)
	require.False(t, loaded)

	newAddress4, err := store.Create("c.example.com", false)
	require.NoError(t, err)
	require.Equal(t, address4, newAddress4, "allocation restarts from the beginning of the range")
	newAddress6, err := store.Create("c.example.com", true)
	require.NoError(t, err)
	require.Equal(t, address6, newAddress6)
	domain, loaded := store.Lookup(newAddress4)
	require.True(t, loaded)
	require.Equal(t, "c.example.com", domain)
}

// With store_fakeip the restart of allocation is saved: a store opened again from the cache file
// after a flush goes on from the start of the ranges, as the flushed one did.
func TestH_StoreResetPersistsInCacheFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	open := func() (*Store, *cachefile.CacheFile) {
		cache := cachefile.New(context.Background(), log.NewNOPFactory().NewLogger("cache"), option.CacheFileOptions{Enabled: true, Path: path, StoreFakeIP: true})
		require.NoError(t, htest.Start(cache, adapter.StartStateInitialize))
		ctx := service.ContextWith[adapter.CacheFile](context.Background(), cache)
		store, err := NewStore(ctx, logger.NOP(), netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("fc00::/18"))
		require.NoError(t, err)
		require.NoError(t, store.Start())
		return store, cache
	}
	store, cache := open()
	first, err := store.Create("a.example.com", false)
	require.NoError(t, err)
	second, err := store.Create("b.example.com", false)
	require.NoError(t, err)
	require.NoError(t, store.Reset())
	require.NoError(t, store.Close())
	require.NoError(t, htest.Close(cache))

	store, cache = open()
	_, loaded := store.Lookup(first)
	require.False(t, loaded, "the flushed mapping is gone from the file")
	address, err := store.Create("c.example.com", false)
	require.NoError(t, err)
	require.Equal(t, first, address, "allocation restarts from the beginning of the range")
	require.NoError(t, store.Close())
	require.NoError(t, htest.Close(cache))

	store, cache = open()
	address, loaded = cache.FakeIPLoadDomain("c.example.com", false)
	require.True(t, loaded, "a mapping made after the flush is kept")
	require.Equal(t, first, address)
	address, err = store.Create("d.example.com", false)
	require.NoError(t, err)
	require.Equal(t, second, address, "and allocation goes on after it")
	require.NoError(t, store.Close())
	require.NoError(t, htest.Close(cache))
}
