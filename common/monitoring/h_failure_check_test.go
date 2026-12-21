package monitoring

import (
	"context"
	"errors"
	"fmt"
	"net"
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

var errRefused = errors.New("connection refused by the proxy")

// failureCheckMonitor is a started monitor (without its first cycle) of one outbound, "proxy",
// whose last result is delay, age old; dials counts the URL tests' connections through it. Its
// connections to a site (port 443) fail.
func failureCheckMonitor(t *testing.T, check *option.FailureCheckOptions, delay uint16, age time.Duration) (*OutboundMonitoring, *atomic.Int64) {
	return failureCheckMonitorWithSites(t, check, delay, age, nil)
}

// failureCheckMonitorWithSites is failureCheckMonitor whose connections to a site (port 443) are
// opened by sites; nil fails them.
func failureCheckMonitorWithSites(t *testing.T, check *option.FailureCheckOptions, delay uint16, age time.Duration, sites func(ctx context.Context) (net.Conn, error)) (*OutboundMonitoring, *atomic.Int64) {
	url, addr := noContentServer(t)
	dials := &atomic.Int64{}
	urlTest := dialTo(addr, func(context.Context) error {
		dials.Add(1)
		time.Sleep(10 * time.Millisecond) // a delay above 0 ms: 0 is untested
		return nil
	})
	proxy := &fakeOutbound{tag: "proxy", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if destination.Port == 443 {
			if sites == nil {
				return nil, errRefused
			}
			return sites(ctx)
		}
		return urlTest(ctx, network, destination)
	}}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:      badoption.Duration(time.Hour),
		URLs:          []string{url},
		MeasureJitter: true, // a test for failures measures none: one connection only
		FailureCheck:  check,
	}, proxy)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	m.access.Lock()
	m.started = true
	m.access.Unlock()
	state := m.reg().outbounds["proxy"]
	state.mu.Lock()
	state.history = adapter.URLTestHistory{Delay: delay, Time: time.Now().Add(-age)}
	state.mu.Unlock()
	return m, dials
}

// failSites fails sites that answered before, through another outbound.
func failSites(m *OutboundMonitoring, sites int, err error) {
	for i := 0; i < sites; i++ {
		failSite(m, fmt.Sprint("site", i, ".example"), err)
	}
}

// failSite fails host through "proxy" after it answered through another outbound.
func failSite(m *OutboundMonitoring, host string, err error) {
	m.ObserveDial("other", host, nil)
	m.ObserveDial("proxy", host, err)
}

func lastResult(m *OutboundMonitoring) adapter.URLTestHistory {
	state := m.reg().outbounds["proxy"]
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.history
}

func isTentative(m *OutboundMonitoring) bool {
	state := m.reg().outbounds["proxy"]
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.tentative
}

// closingServer takes every connection and closes it unanswered, as the server of hiddify-app
// #2991 did with every site.
func closingServer(t *testing.T) func(ctx context.Context) (net.Conn, error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = conn.Read(make([]byte, 1024))
				conn.Close()
			}()
		}
	}()
	var dialer net.Dialer
	return func(ctx context.Context) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", listener.Addr().String())
	}
}

// An outbound whose last test answered is marked unavailable for now as soon as its connections
// to enough different sites fail, and tested at once: when its URL test answers but the sites
// that failed do not answer through it, it is marked failed. A ping alone would keep it
// (hiddify-app #2991: a server that took every connection and closed it unanswered answered every
// test in 150 ms). Until the test ends the groups keep its last result, so its open connections
// stay.
func TestH_FailureCheckMarksAnOutboundWhoseConnectionsFail(t *testing.T) {
	release := make(chan struct{})
	closing := closingServer(t)
	m, dials := failureCheckMonitorWithSites(t, &option.FailureCheckOptions{}, 120, time.Minute, func(ctx context.Context) (net.Conn, error) {
		<-release // the test of the sites waits, so the mark before it can be seen
		return closing(ctx)
	})
	before := lastResult(m)

	failSites(m, defaultFailureCheckFailures-1, errRefused)
	require.Equal(t, before, lastResult(m), "fewer sites than failures: not marked")

	failSite(m, "one-more.example", errRefused)
	marked := lastResult(m)
	require.Equal(t, TimeoutDelay, marked.Delay)
	require.Contains(t, marked.Error, "5 sites failed through it")
	require.True(t, isTentative(m), "unavailable for now, until its test ends")
	his := m.OutboundsHistory("")["proxy"]
	require.NotNil(t, his)
	require.Equal(t, TimeoutDelay, his.Delay, "the app sees it unavailable")
	require.True(t, his.Tentative, "for now")
	require.Equal(t, uint16(120), m.confirmed("group", "proxy", his).Delay, "the groups keep it until the test ends: its connections stay")
	require.Eventually(t, func() bool { return dials.Load() > 0 }, 5*time.Second, 5*time.Millisecond, "tested at once")

	close(release)
	require.Eventually(t, func() bool { return !isTentative(m) }, 5*time.Second, 5*time.Millisecond, "the test ends")
	failed := lastResult(m)
	require.Equal(t, TimeoutDelay, failed.Delay, "the URL test answered, the sites did not: failed")
	require.Contains(t, failed.Error, "sites that failed through it")
	his = m.OutboundsHistory("")["proxy"]
	require.False(t, his.Tentative)
	require.Equal(t, TimeoutDelay, m.confirmed("group", "proxy", his).Delay, "the groups see it failed")

	// failed now: more failures mark nothing again
	failSites(m, 10, errRefused)
	require.Equal(t, failed, lastResult(m))
}

// A burst of failures through an outbound that works (the sites answer through it again) does not
// fail it: its test answers, and its connections were never closed. The mark used to fail it at
// once, until its next test an interval later, and a balancer closed its working downloads and
// calls.
func TestH_FailureCheckKeepsAnOutboundWhoseSitesAnswer(t *testing.T) {
	_, addr := noContentServer(t) // an HTTP server answers a TLS hello, with an error: an answer
	var dialer net.Dialer
	m, dials := failureCheckMonitorWithSites(t, &option.FailureCheckOptions{}, 120, time.Minute, func(ctx context.Context) (net.Conn, error) {
		return dialer.DialContext(ctx, "tcp", addr.String())
	})
	failSites(m, defaultFailureCheckFailures, errRefused)
	require.Eventually(t, func() bool { return dials.Load() > 0 && !isTentative(m) }, 5*time.Second, 5*time.Millisecond, "tested at once")
	result := lastResult(m)
	require.Less(t, result.Delay, TimeoutDelay, "it answered: it works")
	require.Empty(t, result.Error)
}

// What is not marked for its failures: X// that opened between them, closed or canceled connections, an outbound whose last result did
// not answer or is too recent, and any outbound with the check off.
func TestH_FailureCheckLeavesAlone(t *testing.T) {
	cases := []struct {
		name    string
		check   *option.FailureCheckOptions
		delay   uint16
		age     time.Duration
		observe func(m *OutboundMonitoring)
	}{
		{"one site", &option.FailureCheckOptions{}, 120, time.Minute, func(m *OutboundMonitoring) {
			for i := 0; i < 20; i++ {
				failSite(m, "blocked.example", errRefused)
			}
		}},
		{"a connection answered between", &option.FailureCheckOptions{}, 120, time.Minute, func(m *OutboundMonitoring) {
			failSites(m, defaultFailureCheckFailures-1, errRefused)
			m.ObserveDial("proxy", "works.example", nil)
			failSite(m, "late.example", errRefused)
		}},
		{"closed", &option.FailureCheckOptions{}, 120, time.Minute, func(m *OutboundMonitoring) {
			failSites(m, 10, net.ErrClosed)
			failSites(m, 10, context.Canceled)
		}},
		{"failed before", &option.FailureCheckOptions{}, TimeoutDelay, time.Minute, func(m *OutboundMonitoring) {
			failSites(m, 10, errRefused)
		}},
		{"never tested", &option.FailureCheckOptions{}, 0, time.Minute, func(m *OutboundMonitoring) {
			failSites(m, 10, errRefused)
		}},
		{"tested just now", &option.FailureCheckOptions{}, 120, 10 * time.Second, func(m *OutboundMonitoring) {
			failSites(m, 10, errRefused)
		}},
		{"off", nil, 120, time.Minute, func(m *OutboundMonitoring) {
			failSites(m, 10, errRefused)
		}},
		{"sites that never answered", &option.FailureCheckOptions{}, 120, time.Minute, func(m *OutboundMonitoring) {
			// down or blocked at their end, whatever the outbound: they say nothing of it
			for i := 0; i < 10; i++ {
				m.ObserveDial("proxy", fmt.Sprint("never", i, ".example"), errRefused)
			}
		}},
		{"outside the window", &option.FailureCheckOptions{Failures: 2, Window: badoption.Duration(100 * time.Millisecond)}, 120, time.Minute, func(m *OutboundMonitoring) {
			failSite(m, "a.example", errRefused)
			time.Sleep(150 * time.Millisecond)
			failSite(m, "b.example", errRefused)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, dials := failureCheckMonitor(t, c.check, c.delay, c.age)
			c.observe(m)
			time.Sleep(200 * time.Millisecond)
			require.Zero(t, dials.Load(), "not tested")
			require.Equal(t, c.delay, lastResult(m).Delay, "not marked")
		})
	}
}

// A hot reload turns the check on and off (SetSchedule), without a restart.
func TestH_FailureCheckFollowsTheSchedule(t *testing.T) {
	m, dials := failureCheckMonitor(t, nil, 120, time.Minute)
	failSites(m, 10, errRefused)
	time.Sleep(100 * time.Millisecond)
	require.Zero(t, dials.Load())
	require.Equal(t, uint16(120), lastResult(m).Delay)

	m.SetSchedule(option.MonitoringOptions{Interval: badoption.Duration(time.Hour), FailureCheck: &option.FailureCheckOptions{Failures: 2}})
	failSites(m, 2, errRefused)
	require.Equal(t, TimeoutDelay, lastResult(m).Delay)
	require.Eventually(t, func() bool { return dials.Load() > 0 && !isTentative(m) }, 5*time.Second, 5*time.Millisecond, "tested at once")
	require.Equal(t, TimeoutDelay, lastResult(m).Delay, "its sites do not answer through it")
}
