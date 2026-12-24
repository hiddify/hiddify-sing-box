package clock

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

type memoryStore map[string]*adapter.SavedBinary

func (s memoryStore) LoadBinary(tag string) *adapter.SavedBinary { return s[tag] }

func (s memoryStore) SaveBinary(tag string, set *adapter.SavedBinary) error {
	s[tag] = set
	return nil
}

// device is a device whose clock can be set, and a time server that knows the right time.
type device struct {
	access  sync.Mutex
	started time.Time     // the right time
	wrong   time.Duration // the device's clock minus the right time
	slept   time.Duration // how long it slept
	blocked bool
	asked   int
	changes int
}

func (d *device) service(t *testing.T, store Store) *Service {
	s := New(Options{Logger: logger.NOP(), Servers: []M.Socksaddr{{Fqdn: "time.example"}}, OnChange: func() {
		d.access.Lock()
		defer d.access.Unlock()
		d.changes++
	}})
	s.read = func() reading {
		d.access.Lock()
		defer d.access.Unlock()
		return reading{time.Now().Round(0).Add(d.wrong), time.Since(d.started) - d.slept}
	}
	s.exchange = func(ctx context.Context, server M.Socksaddr) (time.Duration, error) {
		d.access.Lock()
		defer d.access.Unlock()
		d.asked++
		if d.blocked {
			return 0, errors.New("blocked")
		}
		return -d.wrong, nil
	}
	s.current.Store(&correction{at: s.read()})
	s.Load(store)
	return s
}

func (d *device) do(change func()) {
	d.access.Lock()
	defer d.access.Unlock()
	change()
}

func requireRight(t *testing.T, s *Service) {
	t.Helper()
	require.Less(t, s.Now().Sub(time.Now()).Abs(), Changed)
}

func run(s *Service) (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	go s.Run(ctx, nil)
	return cancel
}

func TestH_ClockCorrectsAndRemembers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := memoryStore{}
		d := &device{started: time.Now(), wrong: -16 * time.Minute}
		s := d.service(t, store)
		require.Equal(t, 16*time.Minute, time.Now().Sub(s.Now()).Round(time.Second), "the device's clock until a server answers")
		stop := run(s)
		synctest.Wait()
		requireRight(t, s)
		require.Equal(t, 1, d.changes)
		stop()

		// the next run is right before any server answers, and stays so when it does
		d = &device{started: time.Now(), wrong: -16 * time.Minute}
		s = d.service(t, store)
		requireRight(t, s)
		defer run(s)()
		synctest.Wait()
		require.Equal(t, 0, d.changes)
	})
}

// The clock was set right between two runs and no server answers: the old correction would keep
// the device wrong, so it is dropped.
func TestH_ClockDropsAnUnconfirmedCorrection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		store := memoryStore{}
		d := &device{started: time.Now(), wrong: time.Hour}
		stop := run(d.service(t, store))
		synctest.Wait()
		stop()
		d = &device{started: time.Now(), blocked: true}
		s := d.service(t, store)
		defer run(s)()
		time.Sleep(time.Minute)
		synctest.Wait()
		requireRight(t, s)
		require.Equal(t, 1, d.changes)
		time.Sleep(24 * time.Hour)
		synctest.Wait()
		require.Less(t, d.asked, 200, "a blocked server is not asked all the time")
	})
	synctest.Test(t, func(t *testing.T) { // too old
		store := memoryStore{}
		d := &device{started: time.Now(), wrong: time.Hour}
		stop := run(d.service(t, store))
		synctest.Wait()
		stop()
		time.Sleep(cacheMaxAge + 2*time.Hour)
		d = &device{started: time.Now()}
		requireRight(t, d.service(t, store))
	})
}

// The clock is set while the core runs. The time is right at once, also when no server answers.
func TestH_ClockSetWhileRunning(t *testing.T) {
	for _, test := range []struct {
		name          string
		before, after time.Duration
	}{
		{"set right, forward", -16 * time.Minute, 0},
		{"set right, back", time.Hour, 0},
		{"set wrong, back", 0, -time.Hour},
	} {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &device{started: time.Now(), wrong: test.before}
				s := d.service(t, nil)
				defer run(s)()
				synctest.Wait()
				requireRight(t, s)
				d.do(func() { d.wrong, d.blocked = test.after, true })
				requireRight(t, s)
				synctest.Wait()
				requireRight(t, s)
				require.Equal(t, 2, d.asked, "asked again at once")
			})
		})
	}
	t.Run("set wrong, forward", func(t *testing.T) { // looks like a sleep: right once a server answers
		synctest.Test(t, func(t *testing.T) {
			d := &device{started: time.Now()}
			s := d.service(t, nil)
			defer run(s)()
			synctest.Wait()
			d.do(func() { d.wrong = time.Hour })
			s.Now()
			synctest.Wait()
			requireRight(t, s)
		})
	})
	t.Run("sleep", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			d := &device{started: time.Now(), wrong: -time.Hour}
			s := d.service(t, nil)
			defer run(s)()
			synctest.Wait()
			time.Sleep(10 * time.Minute)
			d.do(func() { d.slept, d.blocked = 8*time.Minute, true })
			requireRight(t, s)
			synctest.Wait()
			requireRight(t, s)
		})
	})
}
