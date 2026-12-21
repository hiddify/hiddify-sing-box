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

	"github.com/stretchr/testify/require"
)

var errRefused = errors.New("connection refused by the proxy")

// failureCheckMonitor is a started monitor (without its first cycle) of one outbound, "proxy",
// whose last result is delay, age old; dials counts the connections through it.
func failureCheckMonitor(t *testing.T, check *option.FailureCheckOptions, delay uint16, age time.Duration) (*OutboundMonitoring, *atomic.Int64) {
	url, addr := noContentServer(t)
	dials := &atomic.Int64{}
	proxy := &fakeOutbound{tag: "proxy", dial: dialTo(addr, func(context.Context) error {
		dials.Add(1)
		time.Sleep(10 * time.Millisecond) // a delay above 0 ms: 0 is untested
		return nil
	})}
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

// An outbound whose last test answered is marked failed, without a test, as soon as its
// connections to enough different sites fail: the groups leave it at once, though its URL test
// may still pass (hiddify-app #2991: a server that took every connection and closed it
// unanswered answered every test in 150 ms). The mark stays until its next regular test.
func TestH_FailureCheckMarksAnOutboundWhoseConnectionsFail(t *testing.T) {
	m, dials := failureCheckMonitor(t, &option.FailureCheckOptions{}, 120, time.Minute)
	before := lastResult(m)

	failSites(m, defaultFailureCheckFailures-1, errRefused)
	require.Equal(t, before, lastResult(m), "fewer sites than failures: not marked")

	failSite(m, "one-more.example", errRefused)
	marked := lastResult(m)
	require.Equal(t, TimeoutDelay, marked.Delay)
	require.True(t, marked.Time.After(before.Time), "the mark starts the wait for the next test")
	require.Contains(t, marked.Error, "5 sites failed through it")
	his := m.OutboundsHistory("")["proxy"]
	require.NotNil(t, his)
	require.Equal(t, TimeoutDelay, his.Delay, "the groups see it failed")
	time.Sleep(200 * time.Millisecond)
	require.Zero(t, dials.Load(), "no ping undoes it")
	require.NotContains(t, m.collectCycleTargets(), "proxy", "not due before its interval")

	// failed now: more failures mark nothing again
	failSites(m, 10, errRefused)
	require.Equal(t, marked, lastResult(m))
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
	require.Zero(t, dials.Load())
}
