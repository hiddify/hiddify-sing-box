package psiphon

import (
	"context"
	"syscall"
	"testing"

	"github.com/Psiphon-Labs/psiphon-tunnel-core/psiphon/common/protocol"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/stretchr/testify/require"
)

func psiphonModeOptions(mode, compartment string) option.PsiphonOutboundOptions {
	return option.PsiphonOutboundOptions{PsiphonModeOptions: option.PsiphonModeOptions{ProtocolMode: mode, InproxyPersonalCompartmentID: compartment}}
}

func TestH_PsiphonProtocolModeAutoKeepsEveryProtocol(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"", "auto", "AUTO"} {
		config, err := buildConfig(psiphonModeOptions(mode, ""), defaultEstablishTunnelTimeout, "psiphon")
		require.NoError(t, err)
		require.Equal(t, firstHopProtocols, []string(config.LimitTunnelProtocols), mode)
		require.Empty(t, config.InproxyClientPersonalCompartmentID)
		require.Zero(t, *config.InproxyTunnelProtocolSelectionProbability, "auto has no in-proxy")
	}
}

// The LIGHT protocols of the tunnel core need a proxy of their own, which no option gives: no mode
// tries them, and the core leaves them out of a list that names none.
func TestH_PsiphonModesLeaveLightOut(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"auto", "direct", "cdn", "inproxy"} {
		config, err := buildConfig(psiphonModeOptions(mode, ""), defaultEstablishTunnelTimeout, "psiphon")
		require.NoError(t, err)
		require.False(t, protocol.TunnelProtocols(config.LimitTunnelProtocols).HasLightTunnelProtocols(), mode)
		require.False(t, config.EnablePersonalLightProxyTunnels, mode)
		require.False(t, config.EnableLightProxyFallback, mode)
	}
	for _, tunnelProtocol := range protocol.LightTunnelProtocols {
		require.Contains(t, []string(protocol.DefaultDisabledTunnelProtocols), tunnelProtocol)
	}
}

func TestH_PsiphonProtocolModeDirect(t *testing.T) {
	t.Parallel()
	config, err := buildConfig(psiphonModeOptions("direct", ""), defaultEstablishTunnelTimeout, "psiphon")
	require.NoError(t, err)
	require.NotEmpty(t, config.LimitTunnelProtocols)
	for _, tunnelProtocol := range config.LimitTunnelProtocols {
		require.False(t, protocol.TunnelProtocolUsesFrontedMeek(tunnelProtocol), tunnelProtocol)
	}
	require.Contains(t, []string(config.LimitTunnelProtocols), "OSSH")
	require.False(t, config.FrontedMeekCDNScanUseBuiltInSpec, "no CDN scan without fronted protocols")
}

func TestH_PsiphonProtocolModeCDN(t *testing.T) {
	t.Parallel()
	config, err := buildConfig(psiphonModeOptions("cdn", ""), defaultEstablishTunnelTimeout, "psiphon")
	require.NoError(t, err)
	require.NotEmpty(t, config.LimitTunnelProtocols)
	for _, tunnelProtocol := range config.LimitTunnelProtocols {
		require.True(t, protocol.TunnelProtocolUsesFrontedMeek(tunnelProtocol), tunnelProtocol)
	}
	require.Contains(t, []string(config.LimitTunnelProtocols), "FRONTED-MEEK-CDN-OSSH")
}

func TestH_PsiphonProtocolModeInproxy(t *testing.T) {
	t.Parallel()
	config, err := buildConfig(psiphonModeOptions("inproxy", ""), defaultEstablishTunnelTimeout, "psiphon")
	require.NoError(t, err)
	require.True(t, protocol.TunnelProtocols(config.LimitTunnelProtocols).IsOnlyInproxyTunnelProtocols())
	require.Contains(t, []string(config.LimitTunnelProtocols), "INPROXY-WEBRTC-OSSH")
	for _, tunnelProtocol := range config.LimitTunnelProtocols {
		require.True(t, protocol.TunnelProtocolUsesInproxy(tunnelProtocol), tunnelProtocol)
		require.False(t, protocol.TunnelProtocolUsesFrontedMeekCDN(tunnelProtocol), "the CDN fronted protocols have no in-proxy variant")
	}
	require.Equal(t, 1.0, *config.InproxyTunnelProtocolSelectionProbability)
	require.False(t, config.DisableTactics, "the brokers come with the tactics")
	require.Empty(t, config.InproxyClientPersonalCompartmentID)
}

func TestH_PsiphonPersonalCompartmentImpliesInproxy(t *testing.T) {
	t.Parallel()
	options := psiphonModeOptions("", " my-conduit ")
	require.True(t, usesInproxy(options))
	config, err := buildConfig(options, defaultEstablishTunnelTimeout, "psiphon")
	require.NoError(t, err)
	require.Equal(t, "my-conduit", config.InproxyClientPersonalCompartmentID)
	require.True(t, protocol.TunnelProtocols(config.LimitTunnelProtocols).IsOnlyInproxyTunnelProtocols())
}

func TestH_PsiphonProtocolModeRejected(t *testing.T) {
	t.Parallel()
	_, err := buildConfig(psiphonModeOptions("fast", ""), defaultEstablishTunnelTimeout, "psiphon")
	require.ErrorContains(t, err, "unknown protocol_mode")
	_, err = buildConfig(psiphonModeOptions("cdn", "id"), defaultEstablishTunnelTimeout, "psiphon")
	require.ErrorContains(t, err, "needs protocol_mode inproxy")
	options := psiphonModeOptions("inproxy", "")
	options.UpstreamProxyURL = "socks5://127.0.0.1:1"
	_, err = buildConfig(options, defaultEstablishTunnelTimeout, "psiphon")
	require.ErrorContains(t, err, "upstream_proxy_url")
}

func TestH_PsiphonProtocolModeFiltersTheChainedProtocols(t *testing.T) {
	t.Parallel()
	options := psiphonModeOptions("cdn", "")
	options.Detour = "proxy"
	config, err := buildConfig(options, defaultEstablishTunnelTimeout, "psiphon")
	require.NoError(t, err)
	for _, tunnelProtocol := range config.LimitTunnelProtocols {
		require.True(t, protocol.TunnelProtocolUsesFrontedMeek(tunnelProtocol), tunnelProtocol)
		require.True(t, protocol.TunnelProtocolSupportsUpstreamProxy(tunnelProtocol), "behind a detour: TCP only")
	}
}

func TestH_PsiphonObfuscatedServerListRootURL(t *testing.T) {
	t.Parallel()
	options := psiphonModeOptions("", "")
	options.ObfuscatedServerListRootURL = "https://example.invalid/osl/"
	config, err := buildConfig(options, defaultEstablishTunnelTimeout, "psiphon")
	require.NoError(t, err)
	require.Equal(t, "https://example.invalid/osl/", config.ObfuscatedServerListRootURL)
	require.True(t, isModPsiphon(config, ""), "another server source keeps its files apart")
}

func TestH_PsiphonInproxyNeedsTheFirstHop(t *testing.T) {
	t.Parallel()
	options := psiphonModeOptions("inproxy", "")
	options.Detour = "proxy"
	h := &Outbound{ctx: context.Background(), options: options, logger: log.NewNOPFactory().Logger()}
	require.ErrorContains(t, h.checkInproxyFirstHop(), "first hop")
	h.options.Detour = ""
	require.NoError(t, h.checkInproxyFirstHop())
	h.options = psiphonModeOptions("cdn", "")
	h.options.Detour = "proxy"
	require.NoError(t, h.checkInproxyFirstHop(), "only in-proxy needs it")
}

func TestH_PsiphonDeviceBinderWithoutNetwork(t *testing.T) {
	t.Parallel()
	require.Nil(t, newDeviceBinder(context.Background()), "nothing to bind without a network manager")
	var got uintptr
	binder := &deviceBinder{control: func(network, address string, conn syscall.RawConn) error {
		return conn.Control(func(fd uintptr) { got = fd })
	}}
	_, err := binder.BindToDevice(7)
	require.NoError(t, err)
	require.Equal(t, uintptr(7), got, "the control functions get the core's socket")
}
