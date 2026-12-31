//go:build linux

package tcpreset

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-box/hiddify/decoy222"
)

const (
	// attempts that run at the same time for one connection
	resetAttempts = 4
	resetStagger  = 4 * time.Millisecond
	// connections that are made at the same time to one server
	resetDials = 2
	// rounds that fail before the next lower TTL is tried, and how many are tried
	resetPatience = 2
	resetLower    = 2
)

// resetServer is what the connections to one server share.
type resetServer struct {
	dials chan struct{}

	access sync.Mutex
	fails  int // rounds in a row
	lower  int // than the TTL to begin with
}

var (
	resetAccess  sync.Mutex
	resetServers = map[string]*resetServer{}
)

func resetServerFor(key string) *resetServer {
	resetAccess.Lock()
	defer resetAccess.Unlock()
	s := resetServers[key]
	if s == nil {
		if len(resetServers) > 1000 {
			clear(resetServers)
		}
		s = &resetServer{dials: make(chan struct{}, resetDials)}
		resetServers[key] = s
	}
	return s
}

// done takes the result of a round that used lower.
func (s *resetServer) done(ok bool, lower int) {
	s.access.Lock()
	defer s.access.Unlock()
	if ok {
		s.fails = 0
		return
	}
	if lower != s.lower {
		return
	}
	if s.fails++; s.fails >= resetPatience {
		s.fails = 0
		s.lower = (s.lower + 1) % (resetLower + 1)
	}
}

func (s *resetServer) current() int {
	s.access.Lock()
	defer s.access.Unlock()
	return s.lower
}

// connect makes rounds of attempts until one succeeds. With auto, ttl is only the first to try.
func (r *resetRoute) connect(ctx context.Context, ttl int, auto bool, options *Options) (net.Conn, error) {
	logger := decoy222.LoggerOf(ctx)
	server := resetServerFor(fmt.Sprint(r.local, " ", r.device, " ", r.remote, " ", options.Method, " ", options.TTL))
	select {
	case server.dials <- struct{}{}:
		defer func() { <-server.dials }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	start := time.Now()
	for round := 1; ; round++ {
		lower := 0
		if auto {
			lower = server.current()
		}
		conn, err := r.race(ctx, max(ttl-lower, 1), options)
		if ctx.Err() == nil || err == nil {
			server.done(err == nil, lower)
		}
		if err == nil {
			logger.InfoContext(ctx, "tcp-reset: connected to ", r.remote, " in ", time.Since(start).Round(time.Millisecond), ", round ", round)
			return conn, nil
		}
		logger.DebugContext(ctx, "tcp-reset: round ", round, " to ", r.remote, " failed: ", err)
		if ctx.Err() != nil || errors.Is(err, errSystem) {
			return nil, err
		}
	}
}

// race returns the first of several attempts that succeeds.
func (r *resetRoute) race(ctx context.Context, ttl int, options *Options) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	results := make(chan result, resetAttempts)
	for i := range resetAttempts {
		go func() {
			conn, err := r.attempt(ctx, i, ttl, options)
			results <- result{conn, err}
		}()
	}
	var failed error
	for i := range resetAttempts {
		got := <-results
		if got.err != nil {
			if failed == nil || errors.Is(got.err, errSystem) {
				failed = got.err
			}
			continue
		}
		go func() {
			for range resetAttempts - 1 - i {
				if late := <-results; late.conn != nil {
					late.conn.Close()
				}
			}
		}()
		return got.conn, nil
	}
	return nil, failed
}
