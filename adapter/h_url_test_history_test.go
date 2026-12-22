package adapter

import (
	"encoding/json"
	"testing"

	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing-box/hiddify/redact"
	"github.com/stretchr/testify/require"
)

// The Clash API's proxies and cache.db told the servers of an encrypted config, in the error of a URL
// test that failed.
func TestH_URLTestHistoryHidesAnEncryptedConfig(t *testing.T) {
	t.Cleanup(func() { redact.Set(nil) })
	history := &URLTestHistory{
		Delay: 7, Error: "lookup hidden.example: no such host",
		ServerIpInfo: &ipinfo.IpInfo{IP: "192.0.2.7", CountryCode: "DE", City: "Berlin", Org: "Net"},
	}
	plain, err := json.Marshal(history)
	require.NoError(t, err)
	require.Contains(t, string(plain), "hidden.example")
	require.Contains(t, string(plain), "192.0.2.7")
	var back URLTestHistory
	require.NoError(t, json.Unmarshal(plain, &back))
	require.Equal(t, *history, back)

	redact.Set(redact.New([]string{"hidden.example"}))
	for _, value := range []any{history, *history} {
		hidden, err := json.Marshal(value)
		require.NoError(t, err)
		require.NotContains(t, string(hidden), "hidden.example")
		require.NotContains(t, string(hidden), "192.0.2.7")
		require.NotContains(t, string(hidden), "Berlin")
		require.Contains(t, string(hidden), `"DE"`)
	}
	require.Equal(t, "192.0.2.7", history.ServerIpInfo.IP, "the history itself is unchanged")
}
