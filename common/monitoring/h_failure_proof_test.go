package monitoring

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// directOutbound is a fakeOutbound of the type direct.
type directOutbound struct{ *fakeOutbound }

func (directOutbound) Type() string { return C.TypeDirect }

// proofMonitor is a started monitor (without its first cycle) of "proxy" and "other", which both
// answer the URL test, and answered it a minute ago; a site opens through one while its bool is
// true. direct makes "other" a direct outbound.
func proofMonitor(t *testing.T, direct bool) (m *OutboundMonitoring, testHost string, proxy, other, tests *atomic.Bool) {
	link, addr := noContentServer(t)
	parsed, err := url.Parse(link)
	require.NoError(t, err)
	proxy, other, tests = &atomic.Bool{}, &atomic.Bool{}, &atomic.Bool{}
	outbound := func(tag string, sites *atomic.Bool) *fakeOutbound {
		urlTest := dialTo(addr, func(context.Context) error {
			if tag == "proxy" {
				tests.Store(true)
			}
			time.Sleep(10 * time.Millisecond) // a delay above 0 ms: 0 is untested
			return nil
		})
		return &fakeOutbound{tag: tag, dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
			if destination.Port == 443 { // a site: any address, played by the test server
				if !sites.Load() {
					return nil, errRefused
				}
				var dialer net.Dialer
				return dialer.DialContext(ctx, network, addr.String())
			}
			return urlTest(ctx, network, destination)
		}}
	}
	var second adapter.Outbound = outbound("other", other)
	if direct {
		second = directOutbound{outbound("other", other)}
	}
	m = newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:     badoption.Duration(time.Hour),
		URLs:         []string{link},
		FailureCheck: &option.FailureCheckOptions{},
	}, outbound("proxy", proxy), second)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	m.access.Lock()
	m.started = true
	m.access.Unlock()
	for _, state := range m.reg().outbounds {
		state.mu.Lock()
		state.history = adapter.URLTestHistory{Delay: 120, Time: time.Now().Add(-time.Minute)}
		state.mu.Unlock()
	}
	return m, parsed.Hostname(), proxy, other, tests
}

// failNewSites fails sites that never answered.
func failNewSites(m *OutboundMonitoring, sites int) {
	for i := range sites {
		m.ObserveDial("proxy", fmt.Sprint("new", i, ".example"), errRefused)
	}
}

func testedAgain(t *testing.T, m *OutboundMonitoring, tests *atomic.Bool) {
	require.Eventually(t, func() bool {
		state := m.reg().outbounds["proxy"]
		state.mu.Lock()
		defer state.mu.Unlock()
		return tests.Load() && !state.testing && !state.priorityQueued
	}, 5*time.Second, 5*time.Millisecond)
}

// A server that answers its ping and carries no site, from the start: no site ever answered, so
// none said it is down, and it stayed selected. The sites answer through another outbound, so it
// is failed, and no later ping brings it back until it carries one of them.
func TestH_FailureCheckFindsAServerBadFromTheStart(t *testing.T) {
	m, testHost, proxy, other, tests := proofMonitor(t, false)
	other.Store(true)

	failNewSites(m, 3)
	m.ObserveDial("proxy", testHost, nil) // the apps' own connection check: no more than the ping
	require.False(t, tests.Load())
	failNewSites(m, defaultFailureCheckFailures)
	require.False(t, isTentative(m), "not marked before the comparison")
	testedAgain(t, m, tests)
	require.Equal(t, TimeoutDelay, lastResult(m).Delay)
	require.Contains(t, lastResult(m).Error, "answers through other")

	retest := func(staged bool) {
		tests.Store(false)
		require.True(t, m.enqueueTask(&testTask{outboundTag: "proxy", cycleID: m.cycleSeq.Add(1), priority: true, staged: staged}))
		testedAgain(t, m, tests)
	}
	for _, staged := range []bool{false, true} {
		retest(staged)
		require.Equal(t, TimeoutDelay, lastResult(m).Delay, "its ping answers, its sites still do not")
	}
	proxy.Store(true)
	retest(false)
	require.Less(t, lastResult(m).Delay, TimeoutDelay, "it carries them now")
	require.Nil(t, m.reg().outbounds["proxy"].failedSites.Load())
}

// Sites that answer nowhere are down or blocked themselves: the outbound is kept.
func TestH_FailureCheckKeepsAnOutboundWhoseSitesAreDown(t *testing.T) {
	m, _, _, _, tests := proofMonitor(t, false)
	failNewSites(m, defaultFailureCheckFailures)
	testedAgain(t, m, tests)
	require.Less(t, lastResult(m).Delay, TimeoutDelay)
	require.Nil(t, m.reg().outbounds["proxy"].failedSites.Load())
}

// A direct outbound proves nothing: a site may answer it and no proxy.
func TestH_FailureCheckDoesNotCompareWithDirect(t *testing.T) {
	m, _, _, other, tests := proofMonitor(t, true)
	other.Store(true)
	failNewSites(m, defaultFailureCheckFailures)
	time.Sleep(200 * time.Millisecond)
	require.False(t, tests.Load(), "nothing to compare with: not tested")
	require.Equal(t, uint16(120), lastResult(m).Delay)
}
