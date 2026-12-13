package log

import "context"

type withoutPlatformWritersKey struct{}

// ContextWithoutPlatformWriters keeps a log line out of the platform writers: it still goes to the
// console, the file and the observers. For a caller that already gave the line to the platform
// itself, and whose line would come back to it, as a copy, through the platform writer.
func ContextWithoutPlatformWriters(ctx context.Context) context.Context {
	return context.WithValue(ctx, (*withoutPlatformWritersKey)(nil), true)
}

func platformWritersSkipped(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	skipped, _ := ctx.Value((*withoutPlatformWritersKey)(nil)).(bool)
	return skipped
}
