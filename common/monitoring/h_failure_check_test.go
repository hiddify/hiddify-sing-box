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

func failSites(m *OutboundMonitoring, sites int, err error) {
	for i := 0; i < sites; i++ {
		m.ObserveDial("proxy", fmt.Sprint("site", i, ".example"), err)
	}
}

func lastTest(m *OutboundMonitoring) time.Time {
	state := m.reg().outbounds["proxy"]
	state.mu.Lock()
	defer state.mu.Unlock()
	return state.history.Time
}

// An outbound whose last test answered is tested again, with the URL test only, as soon as its
// connections to enough different sites fail: it was found down only at its next cycle, minutes
// later.
func TestH_FailureCheckTestsAnOutboundWhoseConnectionsFail(t *testing.T) {
	m, dials := failureCheckMonitor(t, &option.FailureCheckOptions{}, 120, time.Minute)
	before := lastTest(m)

	failSites(m, defaultFailureCheckFailures-1, errRefused)
	time.Sleep(200 * time.Millisecond)
	require.Zero(t, dials.Load(), "fewer sites than failures: not tested")

	m.ObserveDial("proxy", "one-more.example", errRefused)
	require.Eventually(t, func() bool { return lastTest(m).After(before) }, 3*time.Second, 5*time.Millisecond, "tested at once")
	require.Eventually(t, m.reg().outbounds["proxy"].tested, 3*time.Second, 5*time.Millisecond)
	require.Equal(t, int64(1), dials.Load(), "the URL test only: no jitter probe after it")
	his := m.OutboundsHistory("")["proxy"]
	require.NotNil(t, his)
	require.Less(t, his.Delay, TimeoutDelay)
}

// What is not tested for its failures: failures of one site only, failures with a connection
// that opened between them, closed or canceled connections, an outbound whose last result did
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
				m.ObserveDial("proxy", "blocked.example", errRefused)
			}
		}},
		{"a connection opened between", &option.FailureCheckOptions{}, 120, time.Minute, func(m *OutboundMonitoring) {
			failSites(m, defaultFailureCheckFailures-1, errRefused)
			m.ObserveDial("proxy", "works.example", nil)
			m.ObserveDial("proxy", "late.example", errRefused)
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
		{"outside the window", &option.FailureCheckOptions{Failures: 2, Window: badoption.Duration(100 * time.Millisecond)}, 120, time.Minute, func(m *OutboundMonitoring) {
			m.ObserveDial("proxy", "a.example", errRefused)
			time.Sleep(150 * time.Millisecond)
			m.ObserveDial("proxy", "b.example", errRefused)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m, dials := failureCheckMonitor(t, c.check, c.delay, c.age)
			c.observe(m)
			time.Sleep(200 * time.Millisecond)
			require.Zero(t, dials.Load(), "not tested")
		})
	}
}

// A hot reload turns the check on and off (SetSchedule), without a restart.
func TestH_FailureCheckFollowsTheSchedule(t *testing.T) {
	m, dials := failureCheckMonitor(t, nil, 120, time.Minute)
	failSites(m, 10, errRefused)
	time.Sleep(100 * time.Millisecond)
	require.Zero(t, dials.Load())

	m.SetSchedule(option.MonitoringOptions{Interval: badoption.Duration(time.Hour), FailureCheck: &option.FailureCheckOptions{Failures: 2}})
	failSites(m, 2, errRefused)
	require.Eventually(t, func() bool { return dials.Load() == 1 }, 3*time.Second, 5*time.Millisecond)
}
