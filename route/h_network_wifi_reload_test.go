package route

import (
	"context"
	"sync/atomic"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/settings"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

type hTestWIFIMonitor struct {
	ssid    string
	started atomic.Int32
	closed  atomic.Int32
}

func (m *hTestWIFIMonitor) ReadWIFIState(context.Context) adapter.WIFIState {
	return adapter.WIFIState{SSID: m.ssid, BSSID: "AA:BB:CC:DD:EE:FF"}
}
func (m *hTestWIFIMonitor) Start() error { m.started.Add(1); return nil }
func (m *hTestWIFIMonitor) Close() error { m.closed.Add(1); return nil }

// hWIFIMonitorFactory replaces the Wi-Fi monitor a hot reload creates, and counts them.
func hWIFIMonitorFactory(t *testing.T, ssid string) (*[]*hTestWIFIMonitor, *atomic.Int32) {
	t.Helper()
	var monitors []*hTestWIFIMonitor
	var created atomic.Int32
	previous := hNewWIFIMonitor
	hNewWIFIMonitor = func(func(adapter.WIFIState)) (settings.WIFIMonitor, error) {
		created.Add(1)
		monitor := &hTestWIFIMonitor{ssid: ssid}
		monitors = append(monitors, monitor)
		return monitor, nil
	}
	t.Cleanup(func() { hNewWIFIMonitor = previous })
	return &monitors, &created
}

func hWIFITestManager(t *testing.T, platform adapter.PlatformInterface) (*NetworkManager, *adapter.Scope) {
	t.Helper()
	logger := log.NewNOPFactory().Logger()
	manager := &NetworkManager{ctx: context.Background(), logger: logger, platformInterface: platform}
	scope := adapter.NewScope(context.Background(), logger)
	manager.hNetwork.scope = scope
	t.Cleanup(func() {
		_ = scope.Close()
		manager.environmentUpdateAccess.Lock()
		if manager.environmentUpdateTimer != nil {
			manager.environmentUpdateTimer.Stop()
		}
		manager.environmentUpdateAccess.Unlock()
	})
	return manager, scope
}

func hWIFIRouteRule(ssid string) option.Rule {
	return option.Rule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultRule{
		RawDefaultRule: option.RawDefaultRule{WIFISSID: badoption.Listable[string]{ssid}},
	}}
}

func hWIFIDNSRule(bssid string) option.DNSRule {
	return option.DNSRule{Type: C.RuleTypeDefault, DefaultOptions: option.DefaultDNSRule{
		RawDefaultDNSRule: option.RawDefaultDNSRule{WIFIBSSID: badoption.Listable[string]{bssid}},
	}}
}

// A route rule with wifi_ssid that a hot reload adds starts the Wi-Fi monitor, which the start
// did not (no rule needed it), and the SSID is read at once; the monitor closes with the manager.
func TestH_HotReloadedWIFIRuleStartsTheMonitor(t *testing.T) {
	monitors, created := hWIFIMonitorFactory(t, "home")
	manager, scope := hWIFITestManager(t, nil)
	require.False(t, manager.NeedWIFIState())

	manager.HReloadWIFIRules(context.Background(), []option.Rule{{Type: C.RuleTypeDefault}}, nil)
	require.Zero(t, created.Load(), "rules without Wi-Fi need no monitor")
	require.False(t, manager.NeedWIFIState())

	manager.HReloadWIFIRules(context.Background(), []option.Rule{{
		Type:           C.RuleTypeLogical,
		LogicalOptions: option.LogicalRule{RawLogicalRule: option.RawLogicalRule{Rules: []option.Rule{hWIFIRouteRule("home")}}},
	}}, nil)
	require.True(t, manager.NeedWIFIState())
	require.EqualValues(t, 1, created.Load())
	monitor := (*monitors)[0]
	require.EqualValues(t, 1, monitor.started.Load())
	require.Equal(t, "home", manager.WIFIState().SSID, "the state is read at once")
	require.Equal(t, "aa:bb:cc:dd:ee:ff", manager.WIFIState().BSSID)

	// one more reload with Wi-Fi rules keeps the running monitor
	manager.HReloadWIFIRules(context.Background(), nil, []option.DNSRule{hWIFIDNSRule("aa:bb:cc:dd:ee:ff")})
	require.EqualValues(t, 1, created.Load())

	require.NoError(t, scope.Close())
	require.EqualValues(t, 1, monitor.closed.Load(), "the monitor closes with the manager")
}

// A DNS rule with wifi_bssid is enough, as at the start.
func TestH_HotReloadedWIFIDNSRuleStartsTheMonitor(t *testing.T) {
	_, created := hWIFIMonitorFactory(t, "office")
	manager, _ := hWIFITestManager(t, nil)
	manager.HReloadWIFIRules(context.Background(), nil, []option.DNSRule{hWIFIDNSRule("aa:bb:cc:dd:ee:ff")})
	require.EqualValues(t, 1, created.Load())
	require.Equal(t, "office", manager.WIFIState().SSID)
}

// After the manager closed, a reload starts nothing that would outlive it.
func TestH_HotReloadedWIFIRuleAfterClose(t *testing.T) {
	monitors, created := hWIFIMonitorFactory(t, "home")
	manager, scope := hWIFITestManager(t, nil)
	require.NoError(t, scope.Close())
	manager.HReloadWIFIRules(context.Background(), []option.Rule{hWIFIRouteRule("home")}, nil)
	require.EqualValues(t, 1, created.Load())
	require.EqualValues(t, 1, (*monitors)[0].closed.Load(), "closed at once")
	require.Nil(t, manager.wifiMonitor)
}

type hWIFIPlatform struct {
	adapter.PlatformInterface
	reads atomic.Int32
}

func (p *hWIFIPlatform) UsePlatformWIFIMonitor() bool { return true }
func (p *hWIFIPlatform) ReadWIFIState(context.Context) adapter.WIFIState {
	p.reads.Add(1)
	return adapter.WIFIState{SSID: "phone"}
}

// With the platform's own Wi-Fi monitor (Android, Apple), no monitor is started, but the state is
// read from the platform.
func TestH_HotReloadedWIFIRuleUsesThePlatformMonitor(t *testing.T) {
	_, created := hWIFIMonitorFactory(t, "home")
	platform := &hWIFIPlatform{}
	manager, _ := hWIFITestManager(t, platform)
	manager.HReloadWIFIRules(context.Background(), []option.Rule{hWIFIRouteRule("phone")}, nil)
	require.Zero(t, created.Load())
	require.True(t, manager.NeedWIFIState())
	require.EqualValues(t, 1, platform.reads.Load())
	require.Equal(t, "phone", manager.WIFIState().SSID)
}
