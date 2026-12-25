package monitoring

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// hDialCounter counts the URL tests' dials that run at once, each held for a while, and who dialed.
type hDialCounter struct {
	access        sync.Mutex
	running, most int
	dialed        map[string]bool
}

func (c *hDialCounter) dialer(tag string, server M.Socksaddr, next func(context.Context, string, M.Socksaddr) (net.Conn, error)) func(context.Context, string, M.Socksaddr) (net.Conn, error) {
	return func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if destination != server { // the exit IP lookup, which runs apart from the tests
			return next(ctx, network, destination)
		}
		c.access.Lock()
		c.running++
		c.most = max(c.most, c.running)
		c.dialed[tag] = true
		c.access.Unlock()
		time.Sleep(50 * time.Millisecond)
		c.access.Lock()
		c.running--
		c.access.Unlock()
		return next(ctx, network, destination)
	}
}

func (c *hDialCounter) seen() (most, dialed int) {
	c.access.Lock()
	defer c.access.Unlock()
	return c.most, len(c.dialed)
}

// hBehindHop is a monitoring of count proxies behind hop, all in the selector "select", which uses
// the last one. hop answers once works is set.
func hBehindHop(t *testing.T, count, workers int, works *atomic.Bool) (*OutboundMonitoring, *hDialCounter, string) {
	url, server := noContentServer(t)
	counter := &hDialCounter{dialed: make(map[string]bool)}
	dial := dialTo(server, func(context.Context) error {
		time.Sleep(3 * time.Millisecond) // a 0 ms delay would read as "not measured"
		if !works.Load() {
			return errors.New("the hop does not work")
		}
		return nil
	})
	outbounds := []adapter.Outbound{&fakeOutbound{tag: "hop", dial: dial}}
	var tags []string
	for i := range count {
		tag := fmt.Sprint("p", i)
		tags = append(tags, tag)
		outbounds = append(outbounds, &fakeOutbound{tag: tag, deps: []string{"hop"}, dial: counter.dialer(tag, server, dial)})
	}
	last := tags[count-1]
	group := &fakeGroup{fakeOutbound: fakeOutbound{tag: "select", deps: tags}, all: tags}
	group.sel(outbounds[count])
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        workers,
		URLs:           []string{url},
		URLTestTimeout: badoption.Duration(time.Second),
	}, append(outbounds, group)...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	return m, counter, last
}

func hStartWorkers(m *OutboundMonitoring, workers int) { // without the regular cycle, which would test them too
	m.workerWG.Add(workers)
	for range workers {
		go m.workerLoop()
	}
}

// A hop is tested, by its own request once it connects: what goes through it is tested again by the
// workers, not all at once (hiddify-app#3085).
func TestH_MonitoringDependentsOfATestedHopAreTestedByTheWorkers(t *testing.T) {
	const count, workers = 60, 3
	var works atomic.Bool
	works.Store(true)
	m, counter, _ := hBehindHop(t, count, workers, &works)
	setHistory(m, "hop", 20, false, nil)
	hStartWorkers(m, workers)
	require.NoError(t, m.TestNow("hop"))
	require.Eventually(t, func() bool { _, dialed := counter.seen(); return dialed == count }, 15*time.Second, 10*time.Millisecond, "every one is tested")
	most, _ := counter.seen()
	require.LessOrEqual(t, most, workers+1, "the workers' tests, and the selected one's")
}

// The hop works again: what was tested through it meanwhile is tested again, the same way.
func TestH_MonitoringDependentsOfARecoveredHopAreTestedByTheWorkers(t *testing.T) {
	const count, workers = 60, 3
	var works atomic.Bool
	m, counter, last := hBehindHop(t, count, workers, &works)
	setHistory(m, "hop", TimeoutDelay, false, nil)
	for i := range count {
		setHistory(m, fmt.Sprint("p", i), TimeoutDelay, false, nil)
	}
	works.Store(true)
	m.retestDependents("hop", make(map[string]bool))
	require.Eventually(t, func() bool { // no worker runs yet
		counter.access.Lock()
		defer counter.access.Unlock()
		return counter.dialed[last]
	}, 2*time.Second, 5*time.Millisecond, "the selected one is tested at once")
	_, dialed := counter.seen()
	require.Equal(t, 1, dialed, "the others wait for a worker")
	hStartWorkers(m, workers)
	require.Eventually(t, func() bool { _, dialed := counter.seen(); return dialed == count }, 15*time.Second, 10*time.Millisecond, "every one is tested")
	most, _ := counter.seen()
	require.LessOrEqual(t, most, workers+1)
}

// One at rest is not created for the test of its hop.
func TestH_MonitoringDependentsAtRestStayAtRest(t *testing.T) {
	var dialed atomic.Int32
	dial := func(context.Context, string, M.Socksaddr) (net.Conn, error) {
		dialed.Add(1)
		return nil, errors.New("fake: unreachable")
	}
	hop := &fakeOutbound{tag: "hop"}
	resting := &fakeLazy{fakeOutbound: fakeOutbound{tag: "resting", deps: []string{"hop"}, dial: dial}}
	used := &fakeOutbound{tag: "used", deps: []string{"hop"}}
	group := &fakeGroup{fakeOutbound: fakeOutbound{tag: "select"}, all: []string{"resting", "used"}, selected: used}
	m := newTestMonitor(t, nil, option.MonitoringOptions{}, hop, resting, used, group)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	m.parkLazy.Store(true)
	setHistory(m, "hop", 20, false, nil)
	setHistory(m, "resting", TimeoutDelay, false, nil)
	hStartWorkers(m, 2)
	m.retestDependents("hop", make(map[string]bool))
	require.NoError(t, m.TestNow("hop"))
	require.Never(t, func() bool { return dialed.Load() > 0 }, dependencyWait+time.Second, 20*time.Millisecond)
}

// A test that found the queue full leaves no mark: a marked outbound is in no later cycle.
func TestH_MonitoringFullQueueLeavesNoMark(t *testing.T) {
	m := newTestMonitor(t, nil, option.MonitoringOptions{}, &fakeOutbound{tag: "a"}, &fakeOutbound{tag: "b"})
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	m.normalQueue = make(chan *testTask, 1)
	require.True(t, m.enqueueTask(&testTask{outboundTag: "a", cycleID: 1}))
	require.False(t, m.enqueueTask(&testTask{outboundTag: "b", cycleID: 1}))
	require.Equal(t, []string{"b"}, m.collectCycleTargets(), "a is queued, b is due")

	retry := <-m.normalQueue // a's turn: its detour is not ready, and the queue is full when it comes back
	require.True(t, m.enqueueTask(&testTask{outboundTag: "b", cycleID: 1}))
	retry.waits++
	retry.cycleID++
	require.False(t, m.enqueueTask(retry))
	require.Equal(t, []string{"a"}, m.collectCycleTargets())
}
