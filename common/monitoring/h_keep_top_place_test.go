package monitoring

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/hiddify/ipinfo"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

func TestH_KeepTopPlaces(t *testing.T) {
	now := time.Now()
	fresh := now.Unix()
	same := topPlaces{sameCountry: true}
	require.True(t, topPlaces{}.any())
	require.False(t, same.any())
	require.False(t, same.equal(topPlaces{}), "turning it on or off starts a new pick")
	require.False(t, topPlaces{}.leavesOut("a", &topPing{Time: fresh, Place: placeDiffers}, true, now), "off: every proxy")

	require.False(t, same.leavesOut("a", nil, false, now), "never tested: it is tested")
	require.False(t, same.leavesOut("a", &topPing{Time: fresh}, false, now))
	require.True(t, same.leavesOut("a", &topPing{Time: fresh}, true, now), "tested, and one of its places is not known yet")
	require.False(t, same.leavesOut("a", &topPing{Time: fresh, Place: placeSame}, true, now))
	require.True(t, same.leavesOut("a", &topPing{Time: fresh, Place: placeDiffers}, false, now), "known to differ: not tested again")
	old := &topPing{Time: now.Add(-previousMaxAge - time.Minute).Unix(), Place: placeDiffers}
	require.False(t, same.leavesOut("a", old, false, now), "looked at again after a day: a server moves")

	both := topPlaces{countries: []string{"DE"}, sameCountry: true}
	require.True(t, both.leavesOut("a", &topPing{Time: fresh, Country: "FR", Place: placeSame}, true, now))
	require.True(t, both.leavesOut("a", &topPing{Time: fresh, Country: "DE", Place: placeDiffers}, true, now))
	require.False(t, both.leavesOut("a", &topPing{Time: fresh, Country: "DE", Place: placeSame}, true, now))

	for address, has := range map[string]bool{
		"": false, "127.0.0.1": false, "192.168.1.2": false, "::ffff:10.0.0.1": false,
		"203.0.113.5": true, "example.com": true,
	} {
		require.Equal(t, has, hasServerPlace(address), address)
	}
}

// placedLazy is a lazy outbound that answers after delay ms, with its exit and its server (at
// server) in these countries, as the lookups through it tell them.
func placedLazy(t *testing.T, tag string, delay int64, server, serverCountry, exitCountry string) *topLazy {
	t.Helper()
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Millisecond)
		switch {
		case r.URL.Path == "/ip":
			fmt.Fprintf(w, `{"ip":"198.51.100.7","country_code":"%s"}`, exitCountry)
		case server != "" && strings.Contains(r.URL.Path, server):
			fmt.Fprintf(w, `{"status":"success","query":"%[1]s","ip":"%[1]s","ipAddress":"%[1]s","country_code":"%[2]s","countryCode":"%[2]s","country":"%[2]s"}`, server, serverCountry)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	t.Cleanup(web.Close)
	lazy := newTopLazy(tag, M.Socksaddr{}, delay)
	var dialer net.Dialer
	lazy.dial = func(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
		time.Sleep(time.Duration(lazy.delay.Load()) * time.Millisecond)
		return dialer.DialContext(ctx, network, web.Listener.Addr().String())
	}
	return lazy
}

func placeOptions(keepTop option.KeepTopOptions) option.MonitoringOptions {
	return option.MonitoringOptions{
		URLs:           []string{"http://test.invalid/generate_204"},
		IpInfoURL:      "http://test.invalid/ip",
		Interval:       badoption.Duration(time.Hour),
		DebounceWindow: badoption.Duration(10 * time.Millisecond),
		URLTestTimeout: badoption.Duration(2 * time.Second),
		KeepTop:        &keepTop,
	}
}

// keep_top.same_country: the fastest whose server is in its exit's country are kept, not the
// fastest of all, and turning it off keeps that one again (hiddify-app #3092).
func TestH_KeepTopSameCountry(t *testing.T) {
	relay := placedLazy(t, "relay", 1, "203.0.113.1", "RU", "GB")
	de := placedLazy(t, "de", 40, "203.0.113.2", "DE", "DE")
	fr := placedLazy(t, "fr", 80, "203.0.113.3", "FR", "FR")
	own := placedLazy(t, "own", 120, "", "", "NL")
	servers := map[string]string{"relay": "203.0.113.1", "de": "203.0.113.2", "fr": "203.0.113.3"}

	for name, test := range map[string]struct {
		count int
		want  []string
	}{
		"a count":              {2, []string{"de", "fr"}},
		"all":                  {0, []string{"de", "fr", "own"}},
		"a count above theirs": {4, []string{"de", "fr", "own"}},
	} {
		t.Run(name, func(t *testing.T) {
			m := newServerTestMonitor(t, nil, placeOptions(option.KeepTopOptions{Count: test.count, SameCountry: true}), servers, relay, de, fr, own)
			require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
			require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
			require.Eventually(t, func() bool {
				return fmt.Sprint(keptLazies(m)) == fmt.Sprint(test.want)
			}, 10*time.Second, 10*time.Millisecond, "kept %v", test.want)
			require.True(t, m.Parked("relay"))

			m.SetKeepTop(&option.KeepTopOptions{Count: 1})
			require.Eventually(t, func() bool {
				return fmt.Sprint(keptLazies(m)) == "[relay]"
			}, 10*time.Second, 10*time.Millisecond, "off: the fastest, wherever its server is")
		})
	}
}

// What the last run knew is only a guess: a proxy kept by it rests once this run's lookup says that
// its server is elsewhere, and another takes its place.
func TestH_KeepTopSameCountryMoved(t *testing.T) {
	for _, count := range []int{0, 1} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			moved := placedLazy(t, "moved", 1, "203.0.113.1", "RU", "DE")
			fr := placedLazy(t, "fr", 60, "203.0.113.3", "FR", "FR")
			servers := map[string]string{"moved": "203.0.113.1", "fr": "203.0.113.3"}
			cache := &fakeCache{data: map[string]*adapter.SavedBinary{}}
			previous := newServerTestMonitor(t, cache, placeOptions(option.KeepTopOptions{}), servers, moved, fr)
			require.NoError(t, htest.Start(previous, adapter.StartStateInitialize))
			for tag, country := range map[string]string{"moved": "DE", "fr": "FR"} {
				state := previous.reg().outbounds[tag]
				state.mu.Lock()
				state.history = adapter.URLTestHistory{
					Delay: 50, Time: time.Now(),
					IpInfo:       &ipinfo.IpInfo{IP: "198.51.100.7", CountryCode: country},
					ServerIpInfo: &ipinfo.IpInfo{IP: "203.0.113.99", CountryCode: country},
				}
				state.mu.Unlock()
			}
			require.NoError(t, previous.saveHistory())

			m := newServerTestMonitor(t, cache, placeOptions(option.KeepTopOptions{Count: count, SameCountry: true}), servers, moved, fr)
			require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
			require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
			require.Eventually(t, func() bool {
				his := m.getUrlTest("moved")
				return his.ServerIpInfo != nil && his.ServerIpInfo.CountryCode == "RU" && fmt.Sprint(keptLazies(m)) == "[fr]"
			}, 10*time.Second, 10*time.Millisecond)
			require.True(t, m.Parked("moved"))
		})
	}
}
