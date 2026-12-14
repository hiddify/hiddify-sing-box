package route

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/dns"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/service"
	"github.com/sagernet/sing/service/pause"

	"github.com/stretchr/testify/require"
)

// hPowerTestManager is a started network manager whose network resets are counted.
func hPowerTestManager(t *testing.T) (*NetworkManager, *hResetHTTPClients, pause.Manager) {
	t.Helper()
	ctx := pause.WithDefaultManager(service.ContextWith[adapter.DNSTransportManager](context.Background(), &hResetDNSServers{}))
	dnsRouter, err := dns.NewRouter(ctx, log.NewNOPFactory(), option.DNSOptions{})
	require.NoError(t, err)
	httpClients := &hResetHTTPClients{}
	startedCtx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	manager := &NetworkManager{
		ctx:          ctx,
		logger:       log.NewNOPFactory().Logger(),
		router:       &Router{dns: dnsRouter, httpClientManager: httpClients},
		endpoint:     hResetNoEndpoints{},
		inbound:      hResetNoInbounds{},
		outbound:     hResetNoOutbounds{},
		pauseManager: service.FromContext[pause.Manager](ctx),
		startedCtx:   startedCtx,
	}
	return manager, httpClients, manager.pauseManager
}

// A suspend pauses the device and resets the network; the resume after it wakes the device and
// resets the network again, as the Windows power events do.
func TestH_DeviceResumeAfterSuspendResetsTheNetwork(t *testing.T) {
	manager, httpClients, pauseManager := hPowerTestManager(t)

	manager.hDeviceSuspend()
	require.True(t, pauseManager.IsDevicePaused(), "a suspend pauses the device")
	require.EqualValues(t, 1, httpClients.resets.Load(), "a suspend closes the connections")

	manager.hDeviceResume()
	require.False(t, pauseManager.IsDevicePaused(), "a resume wakes the device")
	require.Eventually(t, func() bool { return httpClients.resets.Load() == 2 }, 3*time.Second, 10*time.Millisecond,
		"a resume resets the network")
}

// logind's resume is a real resume: it resets the network even with no suspend seen before (the
// Windows EVENT_RESUME only does after a suspend).
func TestH_DeviceResumeWithoutSuspendResetsTheNetwork(t *testing.T) {
	manager, httpClients, pauseManager := hPowerTestManager(t)
	manager.hDeviceResume()
	require.False(t, pauseManager.IsDevicePaused())
	require.Eventually(t, func() bool { return httpClients.resets.Load() == 1 }, 3*time.Second, 10*time.Millisecond)
}
