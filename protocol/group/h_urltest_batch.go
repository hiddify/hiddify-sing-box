package group

// outdated is the outbounds whose test failed and that have no newer result. The results are kept
// when the whole run ends, which takes minutes in a large group, and they are shared: a result that
// another group, or a test the user asked for, got after the failure was erased with the old ones,
// and a group stayed without a result for the outbound it uses until its next run. From
// Leadaxe/sing-box-lx SPEC 019.
func (b *urlTestBatch) outdated() []string {
	b.access.Lock()
	defer b.access.Unlock()
	outdated := make([]string, 0, len(b.deleted))
	for _, tag := range b.deleted {
		if history := b.history.LoadURLTestHistory(tag); history == nil || !history.Time.After(b.failedAt[tag]) {
			outdated = append(outdated, tag)
		}
	}
	return outdated
}
