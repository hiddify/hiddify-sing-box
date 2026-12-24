package cachefile

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/sagernet/bbolt"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/logger"

	"github.com/stretchr/testify/require"
)

func hPendingCount(c *CacheFile) int {
	c.pendingAccess.RLock()
	defer c.pendingAccess.RUnlock()
	return c.pending.count
}

// A corrupted database that cannot be created anew leaves the core without one: the answers waiting
// to be written must not pile up.
func TestH_LostDatabaseDropsPendingWrites(t *testing.T) {
	path := filepath.Join(t.TempDir(), "cache.db")
	c := New(context.Background(), log.NewNOPFactory().NewLogger("cache"), option.CacheFileOptions{Path: path, StoreDNS: true})
	require.NoError(t, htest.Start(c, adapter.StartStateInitialize))
	// A directory with something in it cannot be removed, whoever runs the test.
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.MkdirAll(filepath.Join(path, "occupied"), 0o755))
	require.Error(t, c.update(func(*bbolt.Tx) error { panic("corrupted page") }))
	require.Nil(t, c.database())
	for i := range 20 {
		c.SaveDNSCacheAsync("dns", fmt.Sprint("host", i, ".example."), 1, []byte{1}, time.Now().Add(time.Hour), logger.NOP())
	}
	c.Flush()
	require.Zero(t, hPendingCount(c))
}

// A failed write to a database that is still there is tried again.
func TestH_FailedFlushKeepsPendingWrites(t *testing.T) {
	c := New(context.Background(), log.NewNOPFactory().NewLogger("cache"), option.CacheFileOptions{Path: filepath.Join(t.TempDir(), "cache.db"), StoreDNS: true})
	require.NoError(t, htest.Start(c, adapter.StartStateInitialize))
	require.NoError(t, c.DB.Close())
	c.SaveDNSCacheAsync("dns", "host.example.", 1, []byte{1}, time.Now().Add(time.Hour), logger.NOP())
	c.Flush()
	require.Equal(t, 1, hPendingCount(c))
}
