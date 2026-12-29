package dnspool

import (
	"context"
	"sync"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
)

const (
	// DefaultFillWant is how many working resolvers a pool is filled up to.
	DefaultFillWant = 10
	// DefaultFillConcurrency is how many resolvers are probed at once.
	DefaultFillConcurrency = 100
	// DefaultFillRecheck is how often a filled pool checks that it still has enough working
	// resolvers.
	DefaultFillRecheck = 15 * time.Second
	// DefaultFillRetry is the wait before candidates that failed are probed again; it doubles
	// up to fillRetryMax while none of them answers.
	DefaultFillRetry = 5 * time.Second
	fillRetryMax     = 5 * time.Minute
)

// FillOptions say how a pool is filled from an outbound's candidates.
type FillOptions struct {
	// Candidates are probed in this order (sort them with History.Sort first).
	Candidates []Candidate
	// Probe checks one candidate; nil when it may join the pool.
	Probe func(ctx context.Context, candidate Candidate) error
	// Want is how many working resolvers the pool keeps (DefaultFillWant). A resolver that is
	// down does not count, so once resolvers that worked stop answering, probing resumes from
	// the next candidate, like Soar's discovery.
	Want int
	// Concurrency bounds the probes at once (DefaultFillConcurrency).
	Concurrency int
	// Pace is the least gap between starting two probes (none by default).
	Pace time.Duration
	// Recheck is how often a filled pool is checked again (DefaultFillRecheck).
	Recheck time.Duration
	// Retry is the first wait before failed candidates are probed again (DefaultFillRetry).
	Retry time.Duration
	// History records each probe's result; saved under HistoryKey in Cache after the first
	// resolver joined and at the end of each round.
	History    *History
	Cache      adapter.CacheFile
	HistoryKey string
	// OnFirst runs once, when the first resolver joined.
	OnFirst func()
	// OnNone runs when every candidate failed its probe and none has joined yet; they are probed
	// again.
	OnNone func()
}

// Working is the number of resolvers in the pool that are not down: healthy or rate-limited.
func (p *Pool) Working() int {
	if p == nil {
		return 0
	}
	working := 0
	for _, stat := range p.manager.Stats() {
		if stat.State != "down" {
			working++
		}
	}
	return working
}

// NetworkChanged tells the pool that the device's network changed: a running Fill probes the
// candidates that failed again, at once, as they may answer on the new one.
func (p *Pool) NetworkChanged() {
	if p == nil {
		return
	}
	select {
	case p.networkChanged <- struct{}{}:
	default: // one is waiting already
	}
}

// lastAnswer is when a resolver in the pool last answered.
func (p *Pool) lastAnswer() time.Time {
	var last time.Time
	for _, stat := range p.manager.Stats() {
		if stat.LastValid.After(last) {
			last = stat.LastValid
		}
	}
	return last
}

// Fill probes the candidates and puts the ones that answer into the pool, until Want of them
// work, then checks every Recheck and probes the next candidates whenever fewer work. A candidate
// that failed is not given up: one lost datagram, or a start without a network, would leave the
// tunnel without a resolver until the next connect. Once every candidate had its turn and still
// fewer than Want work, the failed ones are probed again, Concurrency at a time, after a wait that
// doubles while none answers; after a network change all of them get a turn at once. Nothing is
// probed while the device has no network. It returns when every candidate joined or ctx ends,
// with the number of resolvers added.
func (p *Pool) Fill(ctx context.Context, logger log.ContextLogger, options FillOptions) int {
	if options.Want <= 0 {
		options.Want = DefaultFillWant
	}
	if options.Concurrency <= 0 {
		options.Concurrency = DefaultFillConcurrency
	}
	if options.Recheck <= 0 {
		options.Recheck = DefaultFillRecheck
	}
	if options.Retry <= 0 {
		options.Retry = DefaultFillRetry
	}
	if options.History == nil {
		options.History = NewHistory()
	}
	history := options.History
	defer history.Save(options.Cache, options.HistoryKey, logger)
	pauseManager := service.FromContext[pause.Manager](ctx)

	fill := &poolFill{pool: p, logger: logger, options: options, pauseManager: pauseManager, used: make(map[string]bool)}
	total := 0
	fresh := options.Candidates // not probed yet on this network
	var failed []Candidate      // probed without an answer, the one probed longest ago first
	retry := options.Retry
	var retryAt time.Time
	restart := func() {
		fresh, failed = fill.unused(), nil
		retry = options.Retry
	}
	for ctx.Err() == nil && len(fresh)+len(failed) > 0 {
		if pauseManager != nil && pauseManager.IsPaused() {
			noNetwork := pauseManager.IsNetworkPaused()
			pauseManager.WaitActiveContext(ctx)
			if noNetwork {
				restart()
			}
			continue
		}
		wait := options.Recheck
		if need := options.Want - p.Working(); need > 0 {
			var added int
			var lost []Candidate
			switch {
			case len(fresh) > 0:
				added, fresh, lost = fill.round(ctx, fresh, need, true)
				failed = append(failed, lost...)
				if len(fresh) == 0 && len(failed) > 0 {
					retryAt = time.Now().Add(retry)
					if total+added == 0 && ctx.Err() == nil {
						logger.ErrorContext(ctx, "resolver pool: none of the ", len(failed), " resolvers answered the probe, trying again")
						if options.OnNone != nil {
							options.OnNone()
						}
					}
				}
			case !time.Now().Before(retryAt):
				// the failed candidates may be tens of thousands: a few at each turn
				batch := min(options.Concurrency, len(failed))
				var left []Candidate
				added, left, lost = fill.round(ctx, failed[:batch:batch], need, false)
				failed = append(append(left, failed[batch:]...), lost...)
				if added > 0 {
					retry = options.Retry
				} else {
					retry = min(2*retry, fillRetryMax)
				}
				retryAt = time.Now().Add(retry)
			}
			total += added
			if added > 0 {
				history.Save(options.Cache, options.HistoryKey, logger)
				if need > added {
					logger.InfoContext(ctx, "resolver pool: ", p.Working(), " of ", options.Want, " resolvers working")
				}
			}
			if len(fresh)+len(failed) == 0 {
				break
			}
			if len(fresh) == 0 {
				wait = max(time.Until(retryAt), 0)
			}
		} else {
			retry = options.Retry
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-timer.C:
		case <-p.networkChanged:
			restart()
		}
		timer.Stop()
	}
	return total
}

// poolFill is one run of Fill.
type poolFill struct {
	pool         *Pool
	logger       log.ContextLogger
	options      FillOptions
	pauseManager pause.Manager
	firstOnce    sync.Once

	mu   sync.Mutex
	used map[string]bool // the addresses that joined the pool, or that it refused
}

// unused are the candidates that are not in the pool, in the order given to Fill.
func (f *poolFill) unused() []Candidate {
	f.mu.Lock()
	defer f.mu.Unlock()
	var left []Candidate
	for _, candidate := range f.options.Candidates {
		if !f.used[candidate.Address] {
			left = append(left, candidate)
		}
	}
	return left
}

// round probes candidates until need of them joined or they are used up, and returns how many
// joined, the candidates that did not get a turn (those handed out but skipped because the round
// was already full, then those not reached) and the ones that failed. Probes run Concurrency at a
// time, in order. With score set, the failures count in the history.
func (f *poolFill) round(ctx context.Context, candidates []Candidate, need int, score bool) (added int, left []Candidate, failed []Candidate) {
	options := f.options
	var (
		mu         sync.Mutex
		skipped    []Candidate
		failedAt   []time.Time // when the probe of each failed candidate started
		lastAnswer time.Time
	)
	// full also when going on is pointless: a new network starts over, no network answers nothing
	isFull := func() bool {
		if len(f.pool.networkChanged) > 0 || ctx.Err() != nil || f.pauseManager != nil && f.pauseManager.IsPaused() {
			return true
		}
		mu.Lock()
		defer mu.Unlock()
		return added >= need
	}
	slots := make(chan struct{}, options.Concurrency)
	var wg sync.WaitGroup
	handedOut := 0
	for _, candidate := range candidates {
		select { // wait for a free slot, so candidates go out in order
		case slots <- struct{}{}:
		case <-ctx.Done():
		}
		if isFull() {
			break // the slots are this round's own
		}
		handedOut++
		if options.Pace > 0 && handedOut > 1 {
			select {
			case <-time.After(options.Pace):
			case <-ctx.Done():
			}
		}
		wg.Go(func() {
			defer func() { <-slots }()
			if isFull() {
				mu.Lock()
				skipped = append(skipped, candidate)
				mu.Unlock()
				return
			}
			start := time.Now()
			if err := options.Probe(ctx, candidate); err != nil {
				mu.Lock()
				failed = append(failed, candidate)
				failedAt = append(failedAt, start)
				mu.Unlock()
				f.logger.DebugContext(ctx, "resolver ", candidate.Address, " failed: ", err)
				return
			}
			mu.Lock()
			lastAnswer = time.Now()
			mu.Unlock()
			err := f.pool.Add(candidate.Address)
			f.mu.Lock()
			f.used[candidate.Address] = true
			f.mu.Unlock()
			if err != nil {
				f.logger.WarnContext(ctx, "resolver ", candidate.Address, " not added: ", err)
				return
			}
			options.History.Record(candidate.Address, 1)
			mu.Lock()
			added++
			mu.Unlock()
			f.logger.InfoContext(ctx, "resolver ", candidate.Address, " is working and added to the pool")
			f.firstOnce.Do(func() {
				options.History.Save(options.Cache, options.HistoryKey, f.logger)
				if options.OnFirst != nil {
					options.OnFirst()
				}
			})
		})
	}
	wg.Wait()
	if score {
		// A failure says something about the resolver only when the network carried an answer of
		// another one after its probe went out. Without that the device may just be offline, and
		// the saved scores of the resolvers that work would be lost with it.
		if answered := f.pool.lastAnswer(); answered.After(lastAnswer) {
			lastAnswer = answered
		}
		for i, candidate := range failed {
			if failedAt[i].Before(lastAnswer) {
				options.History.Record(candidate.Address, -3)
			}
		}
	}
	return added, append(skipped, candidates[handedOut:]...), failed
}
