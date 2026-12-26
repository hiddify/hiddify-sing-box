package dns

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

type answerLifetimeKey struct{}

// answerLifetime is what the transport asked says of its answer.
type answerLifetime struct {
	lifetime atomic.Int64
	network  uint64 // the network it was asked on, see boundedAnswers
}

// boundedAnswers are the cached answers with a lifetime of their own (KeepAnswerFor). They hold only on
// the network they came from.
type boundedAnswers struct {
	access  sync.Mutex
	keys    map[dnsCacheKey]time.Time // when each expires
	network uint64                    // counts the network changes
}

// contextWithAnswerLifetime lets the transport asked with ctx say how long its answer is kept, see
// KeepAnswerFor.
func (c *Client) contextWithAnswerLifetime(ctx context.Context) context.Context {
	c.bounded.access.Lock()
	defer c.bounded.access.Unlock()
	return context.WithValue(ctx, answerLifetimeKey{}, &answerLifetime{network: c.bounded.network})
}

// KeepAnswerFor bounds how long the client keeps the answer to the query of ctx in its cache, whatever
// the TTL of its records says and also with disable_expire, under which an answer otherwise stays until
// the cache is cleared. A change of the network ends it too. For a transport that does not trust its own
// answer that long.
func KeepAnswerFor(ctx context.Context, lifetime time.Duration) {
	if note, loaded := ctx.Value(answerLifetimeKey{}).(*answerLifetime); loaded {
		note.lifetime.Store(int64(lifetime))
	}
}

// storeBounded keeps message for the lifetime its transport asked for with KeepAnswerFor; false when it
// asked for none. The persistent cache cannot bound one answer under disable_expire, so there it is not
// kept at all, nor is the answer to a query sent before the network changed.
func (c *Client) storeBounded(ctx context.Context, key dnsCacheKey, message *dns.Msg) bool {
	note, loaded := ctx.Value(answerLifetimeKey{}).(*answerLifetime)
	if !loaded || note.lifetime.Load() <= 0 {
		return false
	}
	if c.dnsCache != nil || c.cache == nil {
		return true
	}
	c.bounded.access.Lock()
	defer c.bounded.access.Unlock()
	if c.bounded.network != note.network {
		return true
	}
	now, lifetime := time.Now(), time.Duration(note.lifetime.Load())
	for old, expireAt := range c.bounded.keys {
		if now.After(expireAt) {
			delete(c.bounded.keys, old)
		}
	}
	if c.bounded.keys == nil {
		c.bounded.keys = make(map[dnsCacheKey]time.Time)
	}
	c.bounded.keys[key] = now.Add(lifetime)
	c.cache.AddWithLifetime(key, message.Copy(), lifetime)
	return true
}

// forgetBounded drops the answers that held on the network before.
func (c *Client) forgetBounded() {
	c.bounded.access.Lock()
	defer c.bounded.access.Unlock()
	c.bounded.network++
	for key := range c.bounded.keys {
		c.cache.Remove(key)
	}
	c.bounded.keys = nil
}

func (r *Router) forgetBoundedAnswers() {
	if client, loaded := r.client.(*Client); loaded {
		client.forgetBounded()
	}
}
