package dnstt

import (
	"context"
	"net"
	"slices"
	"sync"

	dnstt "github.com/net2share/vaydns/client"
)

// The tunnels of the outbound: one over all the resolvers, or with single_resolver one for each.
//
// A tunnel is made by one attempt that every connection waiting for it shares, each for as long as
// its own context lives, and with no lock held: the attempt held the outbound's lock through the
// handshake (15 seconds, three times for each connection), the next connections queued for the same,
// and so did the app's proxy list, which asks the outbound for its display type.
//
// A tunnel polls its server for as long as it is open, with a hundred workers for each resolver, so
// each one has to be closed: when it could not be set up, when its session failed, when the
// outbound closes, and, when a resolver that passed its test replaces it, once the last stream on
// it ended.

// dnsTunnel is the part of *dnstt.Tunnel the streams need; tests make their own.
type dnsTunnel interface {
	OpenStream() (net.Conn, error)
	Close() error
}

// tunnelSlot is the place of a tunnel: the one in use, or the attempt that makes it. Outbound.mu
// guards it.
type tunnelSlot struct {
	resolvers []dnstt.Resolver // the tunnel's; nil for all of the outbound's
	tunnel    *sharedTunnel
	attempt   *tunnelAttempt
}

type tunnelAttempt struct {
	waiters  int  // the connections that wait for it; each gets a stream's hold on the tunnel
	outdated bool // a resolver was added meanwhile: only the waiters use the tunnel
	done     chan struct{}
	tunnel   *sharedTunnel // with err, set before done is closed
	err      error
}

// sharedTunnel is a tunnel with the number of its streams, open or being opened. Outbound.mu
// guards the fields up to retired.
type sharedTunnel struct {
	tunnel  dnsTunnel
	streams int
	retired bool // replaced: closed with its last stream
	// opening is held to read while a stream is opened: closing a tunnel clears what that reads
	opening   sync.RWMutex
	closeOnce sync.Once
}

// close closes the tunnel, in the background while a stream is being opened on it.
func (t *sharedTunnel) close() {
	t.closeOnce.Do(func() {
		if t.opening.TryLock() {
			defer t.opening.Unlock()
			_ = t.tunnel.Close()
			return
		}
		go func() {
			t.opening.Lock()
			defer t.opening.Unlock()
			_ = t.tunnel.Close()
		}()
	})
}

// openStreamOn opens a stream on the tunnel of slot, making the tunnel when there is none.
func (c *Outbound) openStreamOn(ctx context.Context, slot *tunnelSlot) (net.Conn, error) {
	shared, err := c.acquireTunnel(ctx, slot)
	if err != nil {
		return nil, err
	}
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, 1)
	go func() {
		shared.opening.RLock()
		conn, err := shared.tunnel.OpenStream()
		shared.opening.RUnlock()
		if err != nil {
			// the tunnel does not reconnect by itself: once its session is closed or stuck, every
			// stream fails on it, so drop it and the next one builds a new tunnel
			c.dropTunnel(slot, shared)
		}
		results <- result{conn, err}
	}()
	select {
	case opened := <-results:
		if opened.err != nil {
			return nil, opened.err
		}
		return &tunnelStream{Conn: opened.conn, release: func() { c.releaseTunnel(shared) }}, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-c.ctx.Done():
		err = net.ErrClosed
	}
	go func() {
		if opened := <-results; opened.err == nil {
			_ = opened.conn.Close()
			c.releaseTunnel(shared)
		}
	}()
	return nil, err
}

// acquireTunnel returns the tunnel of slot with a stream counted on it, for the caller to release.
func (c *Outbound) acquireTunnel(ctx context.Context, slot *tunnelSlot) (*sharedTunnel, error) {
	c.mu.Lock()
	if c.ctx.Err() != nil { // Close cancels before it takes the lock: nothing is made after it
		c.mu.Unlock()
		return nil, net.ErrClosed
	}
	if shared := slot.tunnel; shared != nil {
		shared.streams++
		c.mu.Unlock()
		return shared, nil
	}
	attempt := slot.attempt
	if attempt == nil {
		attempt = &tunnelAttempt{done: make(chan struct{})}
		slot.attempt = attempt
		resolvers := slot.resolvers
		if resolvers == nil {
			resolvers = slices.Clone(c.resolvers)
		}
		go c.runAttempt(slot, attempt, resolvers)
	}
	attempt.waiters++
	c.mu.Unlock()
	var err error
	select {
	case <-attempt.done:
		return attempt.tunnel, attempt.err
	case <-ctx.Done():
		err = ctx.Err()
	case <-c.ctx.Done():
		err = net.ErrClosed
	}
	c.mu.Lock()
	select {
	case <-attempt.done: // just now: the hold it was given is given back
		c.mu.Unlock()
		if attempt.tunnel != nil {
			c.releaseTunnel(attempt.tunnel)
		}
	default:
		attempt.waiters--
		c.mu.Unlock()
	}
	return nil, err
}

func (c *Outbound) runAttempt(slot *tunnelSlot, attempt *tunnelAttempt, resolvers []dnstt.Resolver) {
	tunnel, err := c.newTunnel(resolvers)
	c.mu.Lock()
	slot.attempt = nil
	unused := tunnel
	if err == nil && c.ctx.Err() != nil {
		err = net.ErrClosed
	}
	if err == nil && (attempt.waiters > 0 || !attempt.outdated) {
		unused = nil
		attempt.tunnel = &sharedTunnel{tunnel: tunnel, streams: attempt.waiters, retired: attempt.outdated}
		c.live[attempt.tunnel] = struct{}{}
		if !attempt.outdated {
			slot.tunnel = attempt.tunnel
		}
	}
	attempt.err = err
	close(attempt.done)
	c.mu.Unlock()
	if unused != nil {
		_ = unused.Close()
	}
}

// releaseTunnel gives back a stream's hold on shared.
func (c *Outbound) releaseTunnel(shared *sharedTunnel) {
	c.mu.Lock()
	shared.streams--
	last := shared.retired && shared.streams == 0
	if last {
		delete(c.live, shared)
	}
	c.mu.Unlock()
	if last {
		shared.close()
	}
}

// dropTunnel closes shared, on which a stream could not be opened.
func (c *Outbound) dropTunnel(slot *tunnelSlot, shared *sharedTunnel) {
	c.mu.Lock()
	if slot.tunnel == shared {
		slot.tunnel = nil
	}
	shared.streams--
	delete(c.live, shared)
	c.mu.Unlock()
	shared.close()
}

// renewLocked has the next stream of slot make a new tunnel; the one in use, or being made, serves
// the streams it has. c.mu is held. It returns the tunnel to close, when it has none.
func (c *Outbound) renewLocked(slot *tunnelSlot) *sharedTunnel {
	if slot.attempt != nil {
		slot.attempt.outdated = true
	}
	shared := slot.tunnel
	if shared == nil {
		return nil
	}
	slot.tunnel = nil
	shared.retired = true
	if shared.streams > 0 {
		return nil
	}
	delete(c.live, shared)
	return shared
}

// closeTunnels closes every tunnel; c.ctx has ended, so no new one is made.
func (c *Outbound) closeTunnels() {
	c.mu.Lock()
	live := c.live
	c.live = make(map[*sharedTunnel]struct{})
	c.shared.tunnel = nil
	for _, slot := range c.tunnels {
		if slot != nil {
			slot.tunnel = nil
		}
	}
	c.mu.Unlock()
	for shared := range live {
		shared.close()
	}
}

// tunnelStream is a stream that gives back its hold on the tunnel when it closes.
type tunnelStream struct {
	net.Conn
	closeOnce sync.Once
	release   func()
}

func (s *tunnelStream) Close() error {
	err := s.Conn.Close()
	s.closeOnce.Do(s.release)
	return err
}

func (s *tunnelStream) Upstream() any {
	return s.Conn
}
