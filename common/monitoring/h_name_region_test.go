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

func TestH_RegionFromName(t *testing.T) {
	for name, region := range map[string]string{
		"🇺🇸 128 - Hysteria2/QUIC - 13337":     "US",
		"🇺🇸 128 - Hysteria2/QUIC - 13337 § 0": "US",
		"Germany 🇩🇪 fast":                     "DE",
		"🇳🇱🇩🇪 two flags":                      "NL",
		"no flag":                             "",
		"🏳️ white flag, 🇮 one letter":         "",
		"":                                    "",
	} {
		require.Equal(t, region, regionFromName(name), name)
	}
}

// A proxy named with a flag shows that country as cached IP info until the lookup answers.
func TestH_FlagInNameIsCachedRegion(t *testing.T) {
	const tag = "🇺🇸 128 - Hysteria2/QUIC - 13337"
	flagged := &fakeOutbound{tag: tag}
	plain := &fakeOutbound{tag: "plain"}
	m := newTestMonitor(t, nil, option.MonitoringOptions{}, flagged, plain)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))

	history := m.OutboundsHistory("")
	require.NotNil(t, history[tag].IpInfo)
	require.Equal(t, "US", history[tag].IpInfo.CountryCode)
	require.True(t, history[tag].IpInfoFromCache)
	require.Nil(t, history["plain"].IpInfo)

	m.applyResult(testOutcome{outboundTag: tag, history: adapter.URLTestHistory{Delay: 40, Time: time.Now(), IpInfo: &ipinfo.IpInfo{IP: "5.5.5.5", CountryCode: "DE"}}})
	history = m.OutboundsHistory("")
	require.Equal(t, "DE", history[tag].IpInfo.CountryCode, "the lookup replaces it")
	require.False(t, history[tag].IpInfoFromCache)
}
