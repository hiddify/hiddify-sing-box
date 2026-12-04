package monitoring

import (
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

// The storage held a pointer to the monitoring's own state: a group storing its delay wrote that
// state without the monitoring's lock, and the storage kept the state of a removed outbound.
func TestH_StorageHasItsOwnCopyOfResults(t *testing.T) {
	a := &fakeOutbound{tag: "a"}
	m := newTestMonitor(t, nil, option.MonitoringOptions{}, a)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))

	m.applyResult(testOutcome{outboundTag: "a", history: adapter.URLTestHistory{Delay: 42, Time: time.Now(), IpInfo: &ipinfo.IpInfo{IP: "4.4.4.4"}}})
	m.history.StoreURLTestHistory("a", &adapter.URLTestHistory{Delay: 7, Time: time.Now()}) // a group's own test

	state := m.reg().outbounds["a"]
	state.mu.Lock()
	delay := state.history.Delay
	state.mu.Unlock()
	require.Equal(t, uint16(42), delay, "the group wrote the monitoring's state")
	stored := m.history.LoadURLTestHistory("a")
	require.Equal(t, uint16(7), stored.Delay)
	require.Equal(t, "4.4.4.4", stored.IpInfo.IP, "the group's store keeps the IP info")

	m.applyResult(testOutcome{outboundTag: "a", history: adapter.URLTestHistory{Delay: 50, Time: time.Now(), IpInfo: &ipinfo.IpInfo{IP: "5.5.5.5"}}})
	stored = m.history.LoadURLTestHistory("a")
	require.Equal(t, uint16(50), stored.Delay)
	require.Equal(t, "5.5.5.5", stored.IpInfo.IP)
}
