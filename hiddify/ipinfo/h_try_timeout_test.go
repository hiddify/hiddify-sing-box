package ipinfo

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/log"

	"github.com/stretchr/testify/require"
)

// silentServer answers the paths under /right/ and never the others, as a provider that a proxy
// cannot reach.
func silentServer(t *testing.T) toServer {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/right") {
			w.Write([]byte(`{"ip":"2.2.2.2","country":"NL"}`))
			return
		}
		<-r.Context().Done()
	}))
	t.Cleanup(server.Close)
	return toServer{server.Listener.Addr().String()}
}

func countryIs(path string) Provider {
	return &CountryIsProvider{BaseProvider{URL: "http://a/" + path}}
}

func withProviders(t *testing.T, main, fallback []Provider) {
	savedMain, savedFallback := providers, fallbackProviders
	providers, fallbackProviders = main, fallback
	t.Cleanup(func() { providers, fallbackProviders = savedMain, savedFallback })
}

func lookupCtx(t *testing.T) context.Context {
	ctx, cancel := context.WithTimeout(context.Background(), 900*time.Millisecond)
	t.Cleanup(cancel)
	return ctx
}

// A provider that does not answer leaves time for the next one (hiddify-app #3115).
func TestH_GetIpInfoSilentProviderLeavesTime(t *testing.T) {
	detour := silentServer(t)
	withProviders(t, []Provider{countryIs("silent"), countryIs("right")}, []Provider{countryIs("silent")})
	for range 6 { // from a random provider: both orders
		info, _, err := GetIpInfo(log.NewNOPFactory().Logger(), lookupCtx(t), detour)
		require.NoError(t, err)
		require.Equal(t, "NL", info.CountryCode)
	}
}

// With every provider silent, the custom one too, the fallback still gets its share.
func TestH_GetIpInfoSilentProvidersLeaveTimeForFallback(t *testing.T) {
	detour := silentServer(t)
	silent := countryIs("silent")
	withProviders(t, []Provider{silent, silent, silent, silent}, []Provider{countryIs("right")})
	for _, custom := range []string{"", "http://a/silent"} {
		info, _, err := GetIpInfo(log.NewNOPFactory().Logger(), lookupCtx(t), detour, custom)
		require.NoError(t, err)
		require.Equal(t, "NL", info.CountryCode)
	}
}

// A lookup without an answer ends in its time, and says why.
func TestH_GetIpInfoAllSilentEndsInTime(t *testing.T) {
	detour := silentServer(t)
	withProviders(t, []Provider{countryIs("silent")}, []Provider{countryIs("silent")})
	start := time.Now()
	_, _, err := GetIpInfo(log.NewNOPFactory().Logger(), lookupCtx(t), detour)
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.Less(t, time.Since(start), 2*time.Second)

	ended, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err = GetIpInfo(log.NewNOPFactory().Logger(), ended, detour)
	require.ErrorIs(t, err, context.Canceled)
}

func TestH_LookupIPSilentProviderLeavesTime(t *testing.T) {
	detour := silentServer(t)
	withLookupProviders(t, []func(string) Provider{
		func(ip string) Provider { return countryIs("silent/" + ip) },
		func(ip string) Provider { return countryIs("right/" + ip) },
	})
	for range 6 {
		info, err := LookupIP(log.NewNOPFactory().Logger(), lookupCtx(t), detour, netip.MustParseAddr("2.2.2.2"))
		require.NoError(t, err)
		require.Equal(t, "NL", info.CountryCode)
	}
}
