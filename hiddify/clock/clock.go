// Package clock corrects a wrong device clock without holding up the start: the time comes from
// an NTP server in the background, and until it answers the correction of the last run is used.
package clock

import (
	"context"
	"encoding/json"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/ntp"
	"github.com/sagernet/sing/service/pause"
)

const (
	// Changed is how far the clock must move to matter: Shadowsocks 2022 allows 30 seconds, the
	// strictest protocol that sends the time.
	Changed = 5 * time.Second
	// cacheMaxAge is how old the correction of an earlier run may be.
	cacheMaxAge = 7 * 24 * time.Hour
	// cacheRounds is how many rounds of all servers may fail before the correction of an earlier
	// run is dropped: the device's clock may have been set right since.
	cacheRounds     = 3
	queryTimeout    = 5 * time.Second
	defaultInterval = 30 * time.Minute
	cacheKey        = "ntp_clock_offset"
)

// retryWait is how long to wait after a number of failed rounds.
func retryWait(failed int) time.Duration {
	return min(5*time.Second<<min(failed-1, 10), 10*time.Minute)
}

// Store keeps the correction between runs: the cache file.
type Store interface {
	LoadBinary(tag string) *adapter.SavedBinary
	SaveBinary(tag string, set *adapter.SavedBinary) error
}

type Options struct {
	Dialer   N.Dialer
	Logger   logger.Logger
	Servers  []M.Socksaddr // asked in turn, until one answers
	Interval time.Duration // 30 minutes when zero
	OnChange func()        // the corrected time moved by Changed or more
}

// reading is the device's clock at a moment, and the time since some fixed moment, which setting
// the clock does not change.
type reading struct {
	wall time.Time
	mono time.Duration
}

type correction struct {
	offset   time.Duration
	verified bool    // of this run, not the last one's
	at       reading // when it was right
}

// Service is the corrected clock.
type Service struct {
	options  Options
	store    Store // may be nil
	current  atomic.Pointer[correction]
	request  chan struct{}
	read     func() reading
	exchange func(ctx context.Context, server M.Socksaddr) (time.Duration, error)
}

var _ ntp.TimeService = (*Service)(nil)

func New(options Options) *Service {
	if options.Interval <= 0 {
		options.Interval = defaultInterval
	}
	started := time.Now()
	s := &Service{
		options: options,
		request: make(chan struct{}, 1),
		read: func() reading {
			now := time.Now()
			return reading{now.Round(0), now.Sub(started)}
		},
	}
	s.exchange = func(ctx context.Context, server M.Socksaddr) (time.Duration, error) {
		response, err := ntp.Exchange(ctx, options.Dialer, server)
		if err != nil {
			return 0, err
		}
		return response.ClockOffset, response.Validate()
	}
	s.current.Store(&correction{at: s.read()})
	return s
}

// Load takes the correction of the last run from store, before anything reads the clock.
func (s *Service) Load(store Store) {
	s.store = store
	if store == nil {
		return
	}
	saved := store.LoadBinary(cacheKey)
	if saved == nil {
		return
	}
	var offset time.Duration
	now := s.read()
	if json.Unmarshal(saved.Content, &offset) != nil || now.wall.Sub(saved.LastUpdated).Abs() > cacheMaxAge || offset.Abs() < Changed {
		return
	}
	s.current.Store(&correction{offset: offset, at: now})
	s.options.Logger.Info("the device's clock was ", describe(offset), " in the last run: corrected by that until a time server answers")
}

// Run asks for the time until ctx is done.
func (s *Service) Run(ctx context.Context, pauseManager pause.Manager) {
	if pauseManager != nil {
		element := pauseManager.RegisterCallback(func(event int) {
			if event == pause.EventDeviceWake || event == pause.EventNetworkWake {
				s.ask()
			}
		})
		defer pauseManager.UnregisterCallback(element)
	}
	failed := 0
	for {
		if pauseManager != nil {
			pauseManager.WaitActiveContext(ctx)
		}
		if ctx.Err() != nil {
			return
		}
		select { // what asked before this round is answered by it
		case <-s.request:
		default:
		}
		wait := s.options.Interval
		if err := s.update(ctx); err == nil {
			failed = 0
		} else if ctx.Err() != nil {
			return
		} else {
			failed++
			wait = min(retryWait(failed), s.options.Interval)
			s.options.Logger.Debug("no time server answered, asking again in ", wait, ": ", err)
			if failed == cacheRounds {
				s.dropCached()
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
		case <-timer.C:
		case <-s.request:
		}
		timer.Stop()
	}
}

func (s *Service) ask() {
	select {
	case s.request <- struct{}{}:
	default:
	}
}

func (s *Service) update(ctx context.Context) error {
	var errors []error
	for _, server := range s.options.Servers {
		queryCtx, cancel := context.WithTimeout(ctx, queryTimeout)
		offset, err := s.exchange(queryCtx, server)
		cancel()
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			errors = append(errors, E.Cause(err, server))
			continue
		}
		s.set(&correction{offset: offset, verified: true, at: s.read()})
		if s.store != nil {
			if content, err := json.Marshal(offset); err == nil {
				if err = s.store.SaveBinary(cacheKey, &adapter.SavedBinary{Content: content, LastUpdated: s.read().wall}); err != nil {
					s.options.Logger.Debug("save the clock's correction: ", err)
				}
			}
		}
		return nil
	}
	return E.Errors(errors...)
}

// dropCached goes back to the device's clock when nothing confirms the last run's correction.
func (s *Service) dropCached() {
	if current := s.current.Load(); !current.verified && current.offset != 0 {
		s.set(&correction{at: s.read()})
	}
}

func (s *Service) set(next *correction) {
	before := s.offsetAt(next.at)
	s.current.Store(next)
	if (next.offset - before).Abs() < Changed {
		return
	}
	if next.offset.Abs() < Changed {
		s.options.Logger.Info("using the device's clock")
	} else {
		s.options.Logger.Warn("the device's clock is ", describe(next.offset), ": corrected for the connections")
	}
	if s.options.OnChange != nil {
		s.options.OnChange()
	}
}

func (s *Service) TimeFunc() func() time.Time {
	return s.Now
}

// Now is the corrected time.
func (s *Service) Now() time.Time {
	now := s.read()
	return now.wall.Add(s.offsetAt(now))
}

// offsetAt is the correction at now. When the device's clock was set since the correction was
// taken, the correction is of the old setting: it is adjusted, and the server is asked again.
func (s *Service) offsetAt(now reading) time.Duration {
	for {
		current := s.current.Load()
		jump := now.wall.Sub(current.at.wall) - (now.mono - current.at.mono)
		if jump.Abs() < Changed {
			return current.offset
		}
		next := &correction{offset: current.offset, verified: current.verified, at: now}
		switch {
		case !current.verified:
			next.offset = 0 // not known to be right: the clock was just set, which is better
		case jump < 0 || (jump-current.offset).Abs() < Changed:
			// set back, or set forward to the right time
			next.offset -= jump
		default:
			// Forward by anything else is most often a sleep, during which the time since the
			// fixed moment stands still on some systems: the correction is still right.
		}
		if s.current.CompareAndSwap(current, next) {
			s.ask()
			return next.offset
		}
	}
}

func describe(offset time.Duration) string {
	direction := "slow by "
	if offset < 0 {
		direction = "fast by "
	}
	return direction + offset.Abs().Round(time.Second).String()
}
