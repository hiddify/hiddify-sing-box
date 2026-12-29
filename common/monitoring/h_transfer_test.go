package monitoring

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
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

// transferServer answers the URL test (204) and the speed test contract; with upFails, /__up
// answers 500, as an endpoint that does not work.
func transferServer(t *testing.T, upFails bool) (string, string, M.Socksaddr) {
	t.Helper()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__up":
			io.Copy(io.Discard, r.Body)
			if upFails {
				w.WriteHeader(http.StatusInternalServerError)
			}
		case "/__down":
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			w.Write(make([]byte, n))
		default: // a delay of 0 ms reads as untested
			time.Sleep(3 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL + "/generate_204", server.URL, M.ParseSocksaddr(server.Listener.Addr().String())
}

// stallConn lets the first left bytes up, then stalls until closed: a path that carries a URL
// test but not an upload.
type stallConn struct {
	net.Conn
	left      int
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *stallConn) Write(p []byte) (int, error) {
	if len(p) > c.left {
		<-c.closed
		return 0, net.ErrClosed
	}
	c.left -= len(p)
	return c.Conn.Write(p)
}

func (c *stallConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

func stallingDial(addr M.Socksaddr) func(context.Context, string, M.Socksaddr) (net.Conn, error) {
	plain := dialTo(addr, nil)
	return func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		conn, err := plain(ctx, network, destination)
		if err != nil {
			return nil, err
		}
		return &stallConn{Conn: conn, left: 8 << 10, closed: make(chan struct{})}, nil
	}
}

func transferOf(m *OutboundMonitoring, tag string) *bool {
	return m.getUrlTest(tag).Transfer
}

// startTransferMonitor runs the first cycle, and its transfer check, until tested work.
func startTransferMonitor(t *testing.T, url, endpoint string, tested []string, outbounds ...adapter.Outbound) *OutboundMonitoring {
	return startTransferMonitorWith(t, url, endpoint, 0, tested, outbounds...)
}

func startTransferMonitorWith(t *testing.T, url, endpoint string, concurrency int, tested []string, outbounds ...adapter.Outbound) *OutboundMonitoring {
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        2,
		URLs:           []string{url},
		URLTestTimeout: badoption.Duration(time.Second),
		TransferCheck: &option.TransferCheckOptions{
			Endpoints:     []string{endpoint},
			UploadBytes:   64 << 10,
			DownloadBytes: 128 << 10,
			Timeout:       badoption.Duration(500 * time.Millisecond),
			Concurrency:   concurrency,
		},
	}, outbounds...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart)) // runs the first cycle
	require.Eventually(t, func() bool {
		for _, tag := range tested {
			if his := m.getUrlTest(tag); his == nil || !Worked(his.Delay, his.IsFromCache) {
				return false
			}
		}
		return !m.cycleRunning.Load()
	}, 10*time.Second, 10*time.Millisecond)
	return m
}

// After the cycle the members of the group go through the transfer check: the one that carries
// the URL test but stalls the upload fails it, the other passes, and a member of no group (but
// the one of all) is not checked.
func TestH_MonitoringTransferCheck(t *testing.T) {
	url, endpoint, addr := transferServer(t, false)
	good := &fakeOutbound{tag: "good", dial: dialTo(addr, nil)}
	choked := &fakeOutbound{tag: "choked", dial: stallingDial(addr)}
	alone := &fakeOutbound{tag: "alone", dial: dialTo(addr, nil)}
	grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"good", "choked"}}
	m := startTransferMonitor(t, url, endpoint, []string{"good", "choked", "alone"}, good, choked, alone, grp)

	require.True(t, Worked(m.getUrlTest("choked").Delay, false), "the URL test of choked works")
	require.NotNil(t, transferOf(m, "good"))
	require.True(t, *transferOf(m, "good"))
	require.NotNil(t, transferOf(m, "choked"))
	require.False(t, *transferOf(m, "choked"))
	require.Nil(t, transferOf(m, "alone"))
	require.Equal(t, []string{"choked", "good"}, m.transferCandidates(4))
}

// When no member passes, the endpoint may be what failed: the check tells nothing.
func TestH_MonitoringTransferCheckEndpointDown(t *testing.T) {
	url, endpoint, addr := transferServer(t, true)
	a := &fakeOutbound{tag: "a", dial: dialTo(addr, nil)}
	b := &fakeOutbound{tag: "b", dial: dialTo(addr, nil)}
	grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"a", "b"}}
	m := startTransferMonitor(t, url, endpoint, []string{"a", "b"}, a, b, grp)
	require.Nil(t, transferOf(m, "a"))
	require.Nil(t, transferOf(m, "b"))
}

// An endpoint that refuses the check through one outbound (a rate limit on its exit IP: 429)
// tells nothing about that outbound: it stays unchecked while another member passes.
func TestH_MonitoringTransferCheckRejected(t *testing.T) {
	url, endpoint, addr := transferServer(t, false)
	limited := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__up", "/__down":
			io.Copy(io.Discard, r.Body)
			w.WriteHeader(http.StatusTooManyRequests)
		default:
			time.Sleep(3 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(limited.Close)
	good := &fakeOutbound{tag: "good", dial: dialTo(addr, nil)}
	exit := limited.Listener.Addr().String() // the rated outbound's exit reaches the limited one
	rated := &fakeOutbound{tag: "rated", dial: func(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
		var dialer net.Dialer
		return dialer.DialContext(ctx, network, exit)
	}}
	grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"good", "rated"}}
	m := startTransferMonitor(t, url, endpoint, []string{"good", "rated"}, good, rated, grp)
	require.NotNil(t, transferOf(m, "good"))
	require.True(t, *transferOf(m, "good"))
	require.Nil(t, transferOf(m, "rated"), "a refusal of the endpoint is no failure of the outbound")
}

// A hot reload turns the check on and off with the schedule; without endpoints, or with nothing
// to move either way, it is off. The sizes have no default: a direction of 0 is not checked.
func TestH_MonitoringTransferCheckSchedule(t *testing.T) {
	m := newTestMonitor(t, nil, option.MonitoringOptions{MeasureJitter: true})
	require.True(t, m.measures().jitter)
	require.Nil(t, m.measures().transfer)
	m.SetSchedule(option.MonitoringOptions{TransferCheck: &option.TransferCheckOptions{}})
	require.Nil(t, m.measures().transfer, "no endpoints: off")
	require.False(t, m.measures().jitter)
	m.SetSchedule(option.MonitoringOptions{TransferCheck: &option.TransferCheckOptions{Endpoints: []string{"https://example.invalid"}}})
	require.Nil(t, m.measures().transfer, "nothing to move: off")
	m.SetSchedule(option.MonitoringOptions{TransferCheck: &option.TransferCheckOptions{Endpoints: []string{"https://example.invalid"}, DownloadBytes: 4 << 10}})
	plan := m.measures().transfer
	require.NotNil(t, plan)
	require.Equal(t, 0, plan.upload, "no upload")
	require.Equal(t, 4<<10, plan.download)
	require.Equal(t, defaultTransferCandidates, plan.candidates)
	require.Equal(t, defaultTransferTimeout, plan.timeout)
}

// A result is of the last check: an outbound that is no candidate any more is unchecked again,
// and turning the check off forgets every result. One that had failed stayed ranked last for
// good, with nothing checking it again.
func TestH_MonitoringTransferCheckForgets(t *testing.T) {
	url, endpoint, addr := transferServer(t, false)
	good := &fakeOutbound{tag: "good", dial: dialTo(addr, nil)}
	choked := &fakeOutbound{tag: "choked", dial: stallingDial(addr)}
	alone := &fakeOutbound{tag: "alone", dial: dialTo(addr, nil)}
	grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"good", "choked"}}
	m := startTransferMonitor(t, url, endpoint, []string{"good", "choked", "alone"}, good, choked, alone, grp)

	no := false
	m.setTransfer("alone", &no, 0, nil) // as a check left it when it was a candidate
	m.checkTransfers()
	require.Nil(t, transferOf(m, "alone"), "no candidate now: unchecked again")
	require.NotNil(t, transferOf(m, "choked"))
	require.False(t, *transferOf(m, "choked"), "a candidate keeps the result of this check")

	m.SetSchedule(option.MonitoringOptions{Interval: badoption.Duration(time.Hour)})
	require.Nil(t, m.measures().transfer)
	require.Nil(t, transferOf(m, "good"), "turned off: forgotten")
	require.Nil(t, transferOf(m, "choked"), "turned off: forgotten")
}

// The result of a check that went through an instance a reload replaced meanwhile is dropped:
// the new instance is unchecked.
func TestH_MonitoringTransferCheckReplacedInstance(t *testing.T) {
	url, endpoint, addr := transferServer(t, false)
	good := &fakeOutbound{tag: "good", dial: dialTo(addr, nil)}
	choked := &fakeOutbound{tag: "choked", dial: stallingDial(addr)}
	grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"good", "choked"}}
	m := startTransferMonitor(t, url, endpoint, []string{"good", "choked"}, good, choked, grp)

	yes := true
	m.setTransfer("choked", &yes, 0, good) // not the instance monitored as choked
	require.False(t, *transferOf(m, "choked"))
	m.setTransfer("choked", &yes, 0, choked)
	require.True(t, *transferOf(m, "choked"))
}

// A transfer result that comes while a staged test of the outbound shows a notice (tentative) is
// not stored with that notice: the storage keeps the last result, as applyInterim leaves it, and
// the groups, which read the confirmed result meanwhile, get the transfer result with it. It
// stored the notice's miss as a result: a failed delay for an outbound whose test may still answer.
func TestH_MonitoringTransferCheckDuringNotice(t *testing.T) {
	url, endpoint, addr := transferServer(t, false)
	good := &fakeOutbound{tag: "good", dial: dialTo(addr, nil)}
	choked := &fakeOutbound{tag: "choked", dial: stallingDial(addr)}
	grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"good", "choked"}}
	m := startTransferMonitor(t, url, endpoint, []string{"good", "choked"}, good, choked, grp)

	state := m.getState("good")
	state.mu.Lock()
	delay := state.history.Delay
	state.confirmed = state.history // a staged test's notice, as applyInterim records it
	state.history.Delay = TimeoutDelay
	state.tentative = true
	state.mu.Unlock()

	no := false
	m.setTransfer("good", &no, 0, nil)
	require.Equal(t, delay, m.history.LoadURLTestHistory("good").Delay, "the notice is not stored as a result")
	his := m.OutboundsHistory("grp")["good"]
	require.Equal(t, delay, his.Delay, "the group reads the confirmed result")
	require.NotNil(t, his.Transfer)
	require.False(t, *his.Transfer)
}

// notifyingTransferServer is transferServer, and closes started at the first upload: the
// transfer check runs.
func notifyingTransferServer(t *testing.T) (url, endpoint string, addr M.Socksaddr, started chan struct{}) {
	t.Helper()
	started = make(chan struct{})
	var once sync.Once
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/__up":
			once.Do(func() { close(started) })
			io.Copy(io.Discard, r.Body)
		case "/__down":
			n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
			w.Write(make([]byte, n))
		default:
			time.Sleep(3 * time.Millisecond)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL + "/generate_204", server.URL, M.ParseSocksaddr(server.Listener.Addr().String()), started
}

// startCheckingMonitor starts a monitoring of good and choked in a group, and returns once the
// transfer check of its first cycle runs: choked stalls it for the check's timeout.
func startCheckingMonitor(t *testing.T) *OutboundMonitoring {
	url, endpoint, addr, started := notifyingTransferServer(t)
	good := &fakeOutbound{tag: "good", dial: dialTo(addr, nil)}
	choked := &fakeOutbound{tag: "choked", dial: stallingDial(addr)}
	grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"good", "choked"}}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        2,
		URLs:           []string{url},
		URLTestTimeout: badoption.Duration(time.Second),
		TransferCheck: &option.TransferCheckOptions{
			Endpoints:     []string{endpoint},
			UploadBytes:   64 << 10,
			DownloadBytes: 128 << 10,
			Timeout:       badoption.Duration(500 * time.Millisecond),
		},
	}, good, choked, grp)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	select {
	case <-started:
	case <-time.After(10 * time.Second):
		t.Fatal("the transfer check did not start")
	}
	require.True(t, m.cycleRunning.Load())
	return m
}

// A network reset closes the connections of the check that runs: it says nothing about the
// outbounds, and records nothing. It recorded the transfers the reset broke as failed.
func TestH_MonitoringTransferCheckNetworkReset(t *testing.T) {
	m := startCheckingMonitor(t)
	m.InterfaceUpdated(context.Background())
	require.Eventually(t, func() bool { return !m.cycleRunning.Load() }, 10*time.Second, 10*time.Millisecond)
	require.Nil(t, transferOf(m, "good"))
	require.Nil(t, transferOf(m, "choked"))
}

// A retest asked for while the transfer check runs (a network change) runs when the check is
// over. The mark was read only before the check, so every outbound kept the result of the old
// network until the next interval.
func TestH_MonitoringTransferCheckThenCycleAgain(t *testing.T) {
	m := startCheckingMonitor(t)
	require.EqualValues(t, 1, m.cycleSeq.Load())
	m.retestAll() // the cycle runs: marked to run again
	require.Eventually(t, func() bool { return m.cycleSeq.Load() >= 2 && !m.cycleRunning.Load() }, 10*time.Second, 10*time.Millisecond)
	require.NotNil(t, transferOf(m, "good"))
	require.True(t, *transferOf(m, "good"))
	require.NotNil(t, transferOf(m, "choked"))
	require.False(t, *transferOf(m, "choked"), "the check ran again after the new cycle")
}

// delayingDial waits before every write: a path that carries everything, slowly.
func delayingDial(addr M.Socksaddr, wait time.Duration) func(context.Context, string, M.Socksaddr) (net.Conn, error) {
	plain := dialTo(addr, nil)
	return func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		conn, err := plain(ctx, network, destination)
		if err != nil {
			return nil, err
		}
		return &delayConn{Conn: conn, wait: wait}, nil
	}
}

type delayConn struct {
	net.Conn
	wait time.Duration
}

func (c *delayConn) Write(p []byte) (int, error) {
	time.Sleep(c.wait)
	return c.Conn.Write(p)
}

// The transfer check records how long a member's transfers took when it passed, for a
// balancer's transfer_weight (hiddify-app #2939), and none for a member that failed or whose
// result was forgotten.
func TestH_MonitoringTransferTime(t *testing.T) {
	url, endpoint, addr := transferServer(t, false)
	fast := &fakeOutbound{tag: "fast", dial: dialTo(addr, nil)}
	slow := &fakeOutbound{tag: "slow", dial: delayingDial(addr, 20*time.Millisecond)}
	choked := &fakeOutbound{tag: "choked", dial: stallingDial(addr)}
	grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"fast", "slow", "choked"}}
	m := startTransferMonitor(t, url, endpoint, []string{"fast", "slow", "choked"}, fast, slow, choked, grp)

	require.NotNil(t, transferOf(m, "slow"))
	require.True(t, *transferOf(m, "slow"))
	require.NotZero(t, m.getUrlTest("fast").TransferTime)
	require.Greater(t, m.getUrlTest("slow").TransferTime, m.getUrlTest("fast").TransferTime)
	require.False(t, *transferOf(m, "choked"))
	require.Zero(t, m.getUrlTest("choked").TransferTime, "failed: no time")
	m.forgetTransfers(nil)
	require.Zero(t, m.getUrlTest("fast").TransferTime, "forgotten with the result")
}

// A check that tells the same again renews its time, and forgetting a result forgets its time.
func TestH_MonitoringTransferAt(t *testing.T) {
	url, endpoint, addr := transferServer(t, false)
	good := &fakeOutbound{tag: "good", dial: dialTo(addr, nil)}
	choked := &fakeOutbound{tag: "choked", dial: stallingDial(addr)}
	grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"good", "choked"}}
	m := startTransferMonitor(t, url, endpoint, []string{"good", "choked"}, good, choked, grp)

	for _, tag := range []string{"good", "choked"} {
		his := m.getUrlTest(tag)
		require.False(t, his.TransferAt.IsZero(), tag)
		time.Sleep(5 * time.Millisecond)
		m.setTransfer(tag, his.Transfer, his.TransferTime, nil)
		again := m.getUrlTest(tag)
		require.Equal(t, *his.Transfer, *again.Transfer, tag)
		require.True(t, again.TransferAt.After(his.TransferAt), tag)
	}
	m.forgetTransfers(nil)
	require.True(t, m.getUrlTest("good").TransferAt.IsZero(), "forgotten with the result")
}

// With concurrency 1 the members are checked one at a time, so they do not share the bandwidth
// and their times compare; by default several run at once.
func TestH_MonitoringTransferConcurrency(t *testing.T) {
	for _, concurrency := range []int{1, 0} {
		var running, most atomic.Int32
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/__down":
				now := running.Add(1)
				for seen := most.Load(); now > seen && !most.CompareAndSwap(seen, now); seen = most.Load() {
				}
				time.Sleep(50 * time.Millisecond)
				n, _ := strconv.Atoi(r.URL.Query().Get("bytes"))
				w.Write(make([]byte, n))
				running.Add(-1)
			case "/__up":
				io.Copy(io.Discard, r.Body)
			default:
				time.Sleep(3 * time.Millisecond)
				w.WriteHeader(http.StatusNoContent)
			}
		}))
		addr := M.ParseSocksaddr(server.Listener.Addr().String())
		a := &fakeOutbound{tag: "a", dial: dialTo(addr, nil)}
		b := &fakeOutbound{tag: "b", dial: dialTo(addr, nil)}
		c := &fakeOutbound{tag: "c", dial: dialTo(addr, nil)}
		grp := &fakeGroup{fakeOutbound: fakeOutbound{tag: "grp"}, all: []string{"a", "b", "c"}}
		m := startTransferMonitorWith(t, server.URL+"/generate_204", server.URL, concurrency, []string{"a", "b", "c"}, a, b, c, grp)
		for _, tag := range []string{"a", "b", "c"} {
			require.NotZero(t, m.getUrlTest(tag).TransferTime, tag)
		}
		if concurrency == 1 {
			require.EqualValues(t, 1, most.Load(), "one at a time")
		} else {
			require.Greater(t, most.Load(), int32(1), "the workers run at once")
		}
		server.Close()
	}
}
