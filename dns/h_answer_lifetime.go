package dns

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type answerLifetimeKey struct{}

// contextWithAnswerLifetime lets the transport asked with ctx say how long its answer is kept, see
// KeepAnswerFor.
func contextWithAnswerLifetime(ctx context.Context) context.Context {
	return context.WithValue(ctx, answerLifetimeKey{}, new(atomic.Int64))
}

// KeepAnswerFor bounds how long the client keeps the answer to the query of ctx in its cache, whatever
// the TTL of its records says and also with disable_expire, under which an answer otherwise stays until
// the cache is cleared. For a transport that does not trust its own answer that long.
func KeepAnswerFor(ctx context.Context, lifetime time.Duration) {
	if note, loaded := ctx.Value(answerLifetimeKey{}).(*atomic.Int64); loaded {
		note.Store(int64(lifetime))
	}
}

// storeBounded keeps message for the lifetime its transport asked for with KeepAnswerFor; false when it
// asked for none. The persistent cache cannot bound one answer under disable_expire, so there it is not
// kept at all.
func (c *Client) storeBounded(ctx context.Context, key dnsCacheKey, message *dns.Msg) bool {
	note, loaded := ctx.Value(answerLifetimeKey{}).(*atomic.Int64)
	if !loaded || note.Load() <= 0 {
		return false
	}
	if c.dnsCache == nil && c.cache != nil {
		c.cache.AddWithLifetime(key, message.Copy(), time.Duration(note.Load()))
	}
	return true
}
