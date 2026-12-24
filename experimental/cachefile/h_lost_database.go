package cachefile

// hDropPendingWithoutDatabase empties the write queue when no database is left: resetDB could not
// create a corrupted one anew. Flush keeps a failed batch for the next try, which is right for a
// passing error, but here every try fails, and the queue would grow as long as the core runs.
func (c *CacheFile) hDropPendingWithoutDatabase() bool {
	if c.database() != nil {
		return false
	}
	c.pendingAccess.Lock()
	defer c.pendingAccess.Unlock()
	c.pending = newPendingWrites()
	return true
}
