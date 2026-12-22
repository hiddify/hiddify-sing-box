package box_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/include"

	"github.com/stretchr/testify/require"
)

// An auto select goal of hiddify-app sets the monitoring's interval and jitter measuring (gaming:
// every minute, with jitter). A hot reload sets them on the running monitoring instead of
// refusing, which made the app restart the core and drop its connections (hiddify-app #2522).
func TestH_HotReloadMonitoringSchedule(t *testing.T) {
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// every other answer late: the round trips vary, so a measured jitter is not 0
		if requests.Add(1)%2 == 0 {
			time.Sleep(40 * time.Millisecond)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	ctx := include.Context(context.Background())
	withMonitoring := func(schedule string) string {
		return `{
	"log": {"disabled": true},
	"outbounds": [
		{"type": "selector", "tag": "select", "outbounds": ["a", "b"], "default": "a"},
		{"type": "direct", "tag": "a"},
		{"type": "direct", "tag": "b"}
	],
	"route": {"final": "select"},
	"experimental": {"monitoring": {"urls": ["` + server.URL + `/generate_204"], "ipinfo_url": "` + server.URL + `/ip",
		"url_test_timeout": "5s"` + schedule + `}}
}`
	}
	instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, withMonitoring(`, "interval": "10m"`))})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())
	a := hOutbound(t, instance, "a")
	monitor := monitoring.Get(ctx)
	tested := func(tag string, after time.Time) func() bool {
		return func() bool {
			history := monitor.OutboundsHistory("select")[tag]
			return history != nil && history.Time.After(after)
		}
	}
	require.Eventually(t, tested("a", time.Time{}), 10*time.Second, 20*time.Millisecond, "tested at the start")
	require.Zero(t, monitor.OutboundsHistory("select")["a"].Jitter, "no jitter is measured unless asked")

	// gaming: jitter, and a short interval
	gaming := hParseOptions(t, ctx, withMonitoring(`, "interval": "300ms", "idle_timeout": "1h", "measure_jitter": true`))
	switchedAt := time.Now()
	result, err := instance.HotReloadWithResult(context.Background(), &gaming)
	require.NoError(t, err, "no restart")
	require.True(t, result.MonitoringSchedule)
	require.True(t, result.Outbounds.IsEmpty(), "nothing rebuilt")
	require.Same(t, a, hOutbound(t, instance, "a"))
	// turning jitter on tests every outbound again at once, not at the next interval
	require.Eventually(t, func() bool {
		history := monitor.OutboundsHistory("select")["b"]
		return tested("b", switchedAt)() && history.Jitter > 0
	}, 10*time.Second, 20*time.Millisecond, "jitter measured right after the switch")

	// the new interval runs: tests come again within a few of them, which ten minutes did not
	for range 2 {
		last := monitor.OutboundsHistory("select")["a"].Time
		require.Eventually(t, tested("a", last), 10*time.Second, 20*time.Millisecond, "tested again at the new interval")
	}

	// back to fastest: the defaults, no jitter; the box stays the same
	fastest := hParseOptions(t, ctx, withMonitoring(""))
	result, err = instance.HotReloadWithResult(context.Background(), &fastest)
	require.NoError(t, err)
	require.True(t, result.MonitoringSchedule)
	require.Same(t, a, hOutbound(t, instance, "a"))

	// the same schedule again changes nothing
	result, err = instance.HotReloadWithResult(context.Background(), &fastest)
	require.NoError(t, err)
	require.True(t, result.IsEmpty())

	// other monitoring options still need a restart
	moreWorkers := hParseOptions(t, ctx, withMonitoring(`, "workers": 3`))
	_, err = instance.HotReloadWithResult(context.Background(), &moreWorkers)
	require.EqualError(t, err, "hot reload cannot change: experimental.monitoring.workers")
}

// The test URLs come from the app's connection test URL and a subscription's connection-test-url
// header, so a switch between such profiles changes them: a hot reload sets them on the running
// monitoring, which tests every outbound against them at once, instead of refusing, which
// restarted the core and dropped its connections.
func TestH_HotReloadMonitoringURLs(t *testing.T) {
	var oldHits, newHits atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/old":
			oldHits.Add(1)
		case "/new":
			newHits.Add(1)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)

	ctx := include.Context(context.Background())
	withURLs := func(urls string) string {
		return `{
	"log": {"level": "info", "output": "/dev/null"},
	"outbounds": [
		{"type": "selector", "tag": "select", "outbounds": ["a", "b"], "default": "a"},
		{"type": "direct", "tag": "a"},
		{"type": "direct", "tag": "b"}
	],
	"route": {"final": "select"},
	"experimental": {"monitoring": {"urls": [` + urls + `], "ipinfo_url": "` + server.URL + `/ip",
		"url_test_timeout": "5s", "interval": "10m"}}
}`
	}
	two := `"` + server.URL + `/unused1", "` + server.URL + `/unused2", "` + server.URL + `/old"`
	instance, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, withURLs(two))})
	require.NoError(t, err)
	t.Cleanup(func() { instance.Close() })
	require.NoError(t, instance.Start())
	a := hOutbound(t, instance, "a")
	monitor := monitoring.Get(ctx)
	tested := func(tag string, after time.Time) func() bool {
		return func() bool {
			history := monitor.OutboundsHistory("select")[tag]
			return history != nil && history.Time.After(after)
		}
	}
	require.Eventually(t, tested("a", time.Time{}), 10*time.Second, 20*time.Millisecond, "tested at the start")

	// one URL instead of three: a test that runs on must not index past the new list
	newURL := hParseOptions(t, ctx, withURLs(`"`+server.URL+`/new"`))
	switchedAt := time.Now()
	result, err := instance.HotReloadWithResult(context.Background(), &newURL)
	require.NoError(t, err, "no restart")
	require.True(t, result.MonitoringURLs)
	require.False(t, result.MonitoringSchedule)
	require.True(t, result.Outbounds.IsEmpty(), "nothing rebuilt")
	require.Same(t, a, hOutbound(t, instance, "a"))
	// every outbound is tested again against the new URL at once, not at the next interval
	require.Eventually(t, func() bool {
		return tested("a", switchedAt)() && tested("b", switchedAt)() && newHits.Load() >= 2
	}, 10*time.Second, 20*time.Millisecond, "tested against the new URL right after the switch")

	// the same URLs again change nothing
	result, err = instance.HotReloadWithResult(context.Background(), &newURL)
	require.NoError(t, err)
	require.True(t, result.IsEmpty())
}

// the schedule is reloadable; the check names what is not
func TestH_HotReloadCheckMonitoringSchedule(t *testing.T) {
	ctx := include.Context(context.Background())
	oldOptions := hParseOptions(t, ctx, `{"experimental": {"monitoring": {"urls": ["http://a"], "interval": "10m", "idle_timeout": "30m"}}}`)
	newOptions := hParseOptions(t, ctx, `{"experimental": {"monitoring": {"urls": ["http://a"], "interval": "1m", "idle_timeout": "3m", "measure_jitter": true}}}`)
	require.NoError(t, box.CheckHotReload(ctx, oldOptions, newOptions))
	otherURLs := hParseOptions(t, ctx, `{"experimental": {"monitoring": {"urls": ["http://b", "http://c"], "interval": "1m"}}}`)
	require.NoError(t, box.CheckHotReload(ctx, oldOptions, otherURLs), "the test URLs are reloadable")
	withWorkers := hParseOptions(t, ctx, `{"experimental": {"monitoring": {"urls": ["http://a"], "interval": "1m", "workers": 3}}}`)
	require.EqualError(t, box.CheckHotReload(ctx, oldOptions, withWorkers), "hot reload cannot change: experimental.monitoring.workers")
}

// the failure check is reloadable: the app sends it on every build, and a core whose config
// gains it hot reloads instead of restarting
func TestH_HotReloadCheckMonitoringFailureCheck(t *testing.T) {
	ctx := include.Context(context.Background())
	oldOptions := hParseOptions(t, ctx, `{"experimental": {"monitoring": {"urls": ["http://a"]}}}`)
	newOptions := hParseOptions(t, ctx, `{"experimental": {"monitoring": {"urls": ["http://a"], "failure_check": {"failures": 3, "window": "20s"}}}}`)
	require.NoError(t, box.CheckHotReload(ctx, oldOptions, newOptions))
}
