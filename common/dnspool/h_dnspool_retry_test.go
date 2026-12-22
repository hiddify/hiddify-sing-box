package dnspool

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"
	"github.com/stretchr/testify/require"
)

// hFill runs Fill over candidates whose probe answers while network is set, and counts the probes.
type hFill struct {
	pool    *Pool
	network atomic.Bool
	probes  atomic.Int32
	history *History
	done    chan int
	stop    context.CancelFunc
}

func startFill(t *testing.T, ctx context.Context, network bool, options FillOptions) *hFill {
	t.Helper()
	logger := log.NewNOPFactory().Logger()
	pool, err := StartPool(logger, "test", PoolOptions{}, nil)
	require.NoError(t, err)
	f := &hFill{pool: pool, history: options.History, done: make(chan int, 1)}
	f.network.Store(network)
	options.Probe = func(context.Context, string) error {
		f.probes.Add(1)
		if !f.network.Load() {
			return E.New("no answer")
		}
		return nil
	}
	ctx, f.stop = context.WithCancel(ctx)
	go func() { f.done <- pool.Fill(ctx, logger, options) }()
	t.Cleanup(func() {
		f.stop()
		pool.Close()
	})
	return f
}

func (f *hFill) joined() int { return len(f.pool.Manager().Resolvers()) }

// A resolver whose only probe was lost is probed again. Fill dropped it for good, and a tunnel
// with one or two resolvers had none until the next connect.
func TestH_DnspoolFillRetriesFailed(t *testing.T) {
	t.Parallel()
	f := startFill(t, context.Background(), false, FillOptions{
		Candidates: []Candidate{{Address: "192.0.2.1:53"}, {Address: "192.0.2.2:53"}},
		Retry:      100 * time.Millisecond,
	})
	require.Eventually(t, func() bool { return f.probes.Load() >= 4 }, 5*time.Second, 5*time.Millisecond)
	require.Equal(t, 0, f.joined())
	f.network.Store(true)
	require.Eventually(t, func() bool { return f.joined() == 2 }, 5*time.Second, 5*time.Millisecond)
	select {
	case added := <-f.done: // every candidate joined: nothing is left to do
		require.Equal(t, 2, added)
	case <-time.After(5 * time.Second):
		t.Fatal("Fill did not return with every candidate in the pool")
	}
}

// The waits between the retries double while nothing answers, and each retry takes only
// Concurrency candidates, so a long list on a blocked network costs little.
func TestH_DnspoolFillRetryBacksOff(t *testing.T) {
	t.Parallel()
	candidates := make([]Candidate, 50)
	for i := range candidates {
		candidates[i] = Candidate{Address: "192.0.2." + string(rune('0'+i/10)) + string(rune('0'+i%10)) + ":53"}
	}
	f := startFill(t, context.Background(), false, FillOptions{Candidates: candidates, Concurrency: 5, Retry: 100 * time.Millisecond})
	time.Sleep(time.Second)
	// all of them once, then 5 at 0.1, 0.3 and 0.7 s
	require.GreaterOrEqual(t, f.probes.Load(), int32(55))
	require.LessOrEqual(t, f.probes.Load(), int32(65))
}

// A network change gives every failed candidate a turn at once, without the wait.
func TestH_DnspoolFillNetworkChanged(t *testing.T) {
	t.Parallel()
	f := startFill(t, context.Background(), false, FillOptions{
		Candidates: []Candidate{{Address: "192.0.2.1:53"}, {Address: "192.0.2.2:53"}},
		Retry:      time.Hour,
	})
	require.Eventually(t, func() bool { return f.probes.Load() == 2 }, 5*time.Second, 5*time.Millisecond)
	f.network.Store(true)
	time.Sleep(100 * time.Millisecond)
	require.Equal(t, int32(2), f.probes.Load())
	f.pool.NetworkChanged()
	require.Eventually(t, func() bool { return f.joined() == 2 }, 5*time.Second, 5*time.Millisecond)
	(*Pool)(nil).NetworkChanged() // an outbound without a pool
}

// Without a network nothing is probed, and once it is back the candidates get their turn.
func TestH_DnspoolFillWaitsForNetwork(t *testing.T) {
	t.Parallel()
	ctx := pause.WithDefaultManager(service.ContextWithDefaultRegistry(context.Background()))
	manager := service.FromContext[pause.Manager](ctx)
	manager.NetworkPause()
	f := startFill(t, ctx, true, FillOptions{Candidates: []Candidate{{Address: "192.0.2.1:53"}}, Retry: time.Millisecond})
	time.Sleep(200 * time.Millisecond)
	require.Equal(t, int32(0), f.probes.Load())
	manager.NetworkWake()
	require.Eventually(t, func() bool { return f.joined() == 1 }, 5*time.Second, 5*time.Millisecond)

	// closing ends a Fill that waits for the network
	manager.NetworkPause()
	f = startFill(t, ctx, true, FillOptions{Candidates: []Candidate{{Address: "192.0.2.1:53"}}})
	time.Sleep(50 * time.Millisecond)
	f.stop()
	select {
	case <-f.done:
	case <-time.After(5 * time.Second):
		t.Fatal("Fill did not return after cancel")
	}
}

// Failures while nothing at all answers say nothing about the resolvers: the saved scores, the
// order of the next start, stay.
func TestH_DnspoolFillKeepsScoresOffline(t *testing.T) {
	t.Parallel()
	cache := &memoryCache{data: map[string]*adapter.SavedBinary{}}
	history := NewHistory()
	history.Record("192.0.2.1:53", 6)
	f := startFill(t, context.Background(), false, FillOptions{
		Candidates: []Candidate{{Address: "192.0.2.1:53"}, {Address: "192.0.2.2:53"}},
		Retry:      time.Millisecond,
		History:    history,
		Cache:      cache,
		HistoryKey: "k",
	})
	require.Eventually(t, func() bool { return f.probes.Load() >= 6 }, 5*time.Second, 5*time.Millisecond)
	f.stop()
	<-f.done
	require.Equal(t, 6, LoadHistory(cache, "k").Score("192.0.2.1:53"))
	require.Equal(t, 0, LoadHistory(cache, "k").Score("192.0.2.2:53"))
}

// Fill runs beside NetworkChanged from other goroutines (run with -race).
func TestH_DnspoolFillNetworkChangedConcurrently(t *testing.T) {
	t.Parallel()
	f := startFill(t, context.Background(), false, FillOptions{
		Candidates: []Candidate{{Address: "192.0.2.1:53"}, {Address: "192.0.2.2:53"}}, Retry: time.Millisecond,
	})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 50 {
				f.pool.NetworkChanged()
				time.Sleep(time.Millisecond)
			}
		})
	}
	wg.Wait()
	f.network.Store(true)
	require.Eventually(t, func() bool { return f.joined() == 2 }, 5*time.Second, 5*time.Millisecond)
	require.Equal(t, 2, <-f.done)
}
