package monitoring

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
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

// A phone that sleeps on a poor mobile line loses its network and gets it back again and again. Nothing
// is tested meanwhile, and the wake has one retest, however often it happened (hiddify-app #3176).
func TestH_NetworkChangesDuringASleepAreOneRetestAtTheWake(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer server.Close()
	var dials atomic.Int32
	proxy := &fakeOutbound{tag: "a", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		dials.Add(1)
		return new(net.Dialer).DialContext(ctx, network, destination.String())
	}}
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		URLs:           []string{server.URL},
		URLTestTimeout: badoption.Duration(time.Second),
	}, proxy)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	require.Eventually(t, func() bool { return dials.Load() > 0 && !m.cycleRunning.Load() }, 3*time.Second, 10*time.Millisecond, "the first cycle ends")
	time.Sleep(200 * time.Millisecond) // the IP lookup dials after it
	cycles, dialed := m.cycleSeq.Load(), dials.Load()

	m.pause.DevicePause()
	for range 2 {
		m.pause.NetworkPause()
		m.NetworkChanged() // the network is lost
		time.Sleep(networkRetestDelay + 300*time.Millisecond)
		m.pause.NetworkWake()
		m.NetworkChanged() // and back
		time.Sleep(networkRetestDelay + 300*time.Millisecond)
	}
	require.Equal(t, cycles, m.cycleSeq.Load(), "a cycle ran while the device slept")
	require.Equal(t, dialed, dials.Load(), "an outbound was tested while the device slept")

	m.pause.DeviceWake()
	require.Eventually(t, func() bool { return dials.Load() > dialed && !m.cycleRunning.Load() }, networkRetestDelay+2*time.Second, 10*time.Millisecond, "the wake has the outbounds tested")
	time.Sleep(networkRetestDelay + 300*time.Millisecond)
	require.Equal(t, cycles+1, m.cycleSeq.Load(), "one retest for all of the changes")

	m.pause.DevicePause()
	m.pause.DeviceWake()
	time.Sleep(networkRetestDelay + 300*time.Millisecond)
	require.Equal(t, cycles+1, m.cycleSeq.Load(), "a sleep without a change has no retest")
}

// No proxy worked when the device fell asleep. The probes of the outage rest with it, and the wake
// tests every outbound: they were left failed until their next cycle, an hour later here.
func TestH_WakeEndsAnOutageOfBeforeTheSleep(t *testing.T) {
	online, tests := &atomic.Bool{}, &atomic.Int64{}
	m := outageMonitor(t, online, nil, tests, "a", "b")
	require.Eventually(t, m.outage.on.Load, 15*time.Second, 5*time.Millisecond)
	m.pause.DevicePause()
	require.Eventually(t, func() bool { return !m.outage.on.Load() && !m.cycleRunning.Load() }, 15*time.Second, 5*time.Millisecond, "its probes rest")
	time.Sleep(200 * time.Millisecond)
	settled := tests.Load()
	online.Store(true)
	time.Sleep(networkRetestDelay + 300*time.Millisecond)
	require.Equal(t, settled, tests.Load(), "tested while the device slept")
	m.pause.DeviceWake()
	require.Eventually(t, func() bool { return works(m, "a") && works(m, "b") }, networkRetestDelay+3*time.Second, 5*time.Millisecond)
}
