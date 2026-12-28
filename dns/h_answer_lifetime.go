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

// boundedAnswers are the cached answers with a lifetime of their own (KeepAnswerFor), in memory only.
// They hold only on the network they came from.
//
// With disable_expire, or optimistic, one whose lifetime is over is used once more while it is asked for again:
// what is found then takes its place. An answer has a lifetime where a server is asked only when
// all others were silent (last_resort of a group), so asking again costs the silence of each of them,
// and the connections waited 3 seconds for the name of their server, every 5 minutes
// (hiddify-app #3128).
type boundedAnswers struct {
	access  sync.Mutex
	kept    map[dnsCacheKey]boundedAnswer
	network uint64 // counts the network changes
}

type boundedAnswer struct {
	message  *dns.Msg
	expireAt time.Time
	usedTill time.Time // after its lifetime, see staleLifetimes
}

// staleLifetimes is for how many lifetimes more an answer may be used while it is asked for again. A
// name not looked up for longer is asked for first: its address may be another one by now.
const staleLifetimes = 12

// contextWithAnswerLifetime lets the transport asked with ctx say how long its answer is kept, see
// KeepAnswerFor.
func (c *Client) contextWithAnswerLifetime(ctx context.Context) context.Context {
	c.bounded.access.Lock()
	defer c.bounded.access.Unlock()
	return context.WithValue(ctx, answerLifetimeKey{}, &answerLifetime{network: c.bounded.network})
}

// KeepAnswerFor bounds how long the client keeps the answer to the query of ctx in its cache before it asks
// again, whatever the TTL of its records says and also with disable_expire, under which an answer otherwise
// stays until the cache is cleared. A change of the network ends it at once. For a transport that does not
// trust its own answer that long.
func KeepAnswerFor(ctx context.Context, lifetime time.Duration) {
	if note, loaded := ctx.Value(answerLifetimeKey{}).(*answerLifetime); loaded {
		note.lifetime.Store(int64(lifetime))
	}
}

// storeBounded keeps message for the lifetime its transport asked for with KeepAnswerFor; false when it
// asked for none: message then replaces what was kept. The answer to a query sent before the network
// changed is not kept.
func (c *Client) storeBounded(ctx context.Context, key dnsCacheKey, message *dns.Msg) bool {
	note, loaded := ctx.Value(answerLifetimeKey{}).(*answerLifetime)
	c.bounded.access.Lock()
	defer c.bounded.access.Unlock()
	if !loaded || note.lifetime.Load() <= 0 {
		delete(c.bounded.kept, key)
		return false
	}
	if c.bounded.network != note.network {
		return true
	}
	now, lifetime := time.Now(), time.Duration(note.lifetime.Load())
	for old, answer := range c.bounded.kept {
		if now.After(answer.usedTill) || len(c.bounded.kept) >= int(c.cacheCapacity) {
			delete(c.bounded.kept, old)
		}
	}
	if c.bounded.kept == nil {
		c.bounded.kept = make(map[dnsCacheKey]boundedAnswer)
	}
	answer := boundedAnswer{message: message.Copy(), expireAt: now.Add(lifetime)}
	answer.usedTill = answer.expireAt
	if c.disableExpire || c.optimisticTimeout > 0 {
		answer.usedTill = answer.expireAt.Add(staleLifetimes * lifetime)
	}
	c.bounded.kept[key] = answer
	return true
}

// loadBounded is the answer kept for key; isStale when its lifetime is over, so it is to be asked for again.
func (c *Client) loadBounded(key dnsCacheKey) (response *dns.Msg, timeToLive int, isStale bool) {
	c.bounded.access.Lock()
	defer c.bounded.access.Unlock()
	answer, loaded := c.bounded.kept[key]
	if !loaded {
		return nil, 0, false
	}
	now := time.Now()
	if now.After(answer.usedTill) {
		delete(c.bounded.kept, key)
		return nil, 0, false
	}
	response = answer.message.Copy()
	if now.After(answer.expireAt) {
		normalizeTTL(response, 1)
		return response, 0, true
	}
	if !c.disableExpire {
		timeToLive = int(answer.expireAt.Sub(now).Seconds())
		normalizeTTL(response, uint32(timeToLive))
	}
	return response, timeToLive, false
}

// forgetBounded drops the answers that held on the network before.
func (c *Client) forgetBounded() {
	c.bounded.access.Lock()
	defer c.bounded.access.Unlock()
	c.bounded.network++
	c.bounded.kept = nil
}

func (c *Client) clearBounded() {
	c.bounded.access.Lock()
	defer c.bounded.access.Unlock()
	c.bounded.kept = nil
}

func (r *Router) forgetBoundedAnswers() {
	if client, loaded := r.client.(*Client); loaded {
		client.forgetBounded()
	}
}
