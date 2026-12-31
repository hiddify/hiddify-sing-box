package box_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/include"
	"github.com/stretchr/testify/require"
)

// The names of failed sites reach the second proxy only when the route rules let the sites go through
// it, and never with disable_comparison.
func TestH_FailureCheckComparison(t *testing.T) {
	for _, tc := range []struct{ name, setting, route string }{
		{"default", "", "all"}, {"isolated", `,"disable_comparison":true`, "all"},
		{"reload", "", "all"}, {"history", `,"disable_comparison":true`, "all"},
		{"routed", "", "primary"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var count [2]atomic.Int32
			release := make(chan struct{})
			proxy := func(i int) int {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.Host, ".lab.invalid:443") {
						count[i].Add(1)
						if i == 0 && tc.name == "reload" {
							select {
							case <-release:
							case <-time.After(3 * time.Second):
								t.Error("comparison did not resume")
							}
						}
					}
					if r.Method != "CONNECT" || r.Host != "127.0.0.1:7443" {
						http.Error(w, "unavailable", 502)
						return
					}
					c, buf, err := w.(http.Hijacker).Hijack()
					if err != nil {
						return
					}
					defer c.Close()
					c.SetDeadline(time.Now().Add(2 * time.Second))
					fmt.Fprint(buf, "HTTP/1.1 200 OK\r\n\r\n")
					buf.Flush()
					req, err := http.ReadRequest(buf.Reader)
					if err != nil {
						return
					}
					req.Body.Close()
					fmt.Fprint(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
				}))
				t.Cleanup(s.Close)
				return s.Listener.Addr().(*net.TCPAddr).Port
			}
			raw := fmt.Sprintf(`{"log":{"disabled":true},"experimental":{"monitoring":{"interval":"1h","retest_gap":"1ms","failure_check":{"failures":5,"window":"30s","min_interval":"1ms"%s},"urls":["http://127.0.0.1:7443/check"],"ipinfo_url":"http://127.0.0.1:1/disabled"}},
 "route":{"rules":[{"domain_suffix":["lab.invalid"],"outbound":"%s"}]},
 "outbounds":[{"type":"http","tag":"primary","server":"127.0.0.1","server_port":%d},
 {"type":"http","tag":"secondary","server":"127.0.0.1","server_port":%d},
 {"type":"selector","tag":"all","outbounds":["primary","secondary"]}]}`, tc.setting, tc.route, proxy(0), proxy(1))
			ctx := include.Context(context.Background())
			b, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, raw)})
			require.NoError(t, err)
			defer b.Close()
			if tc.name == "reload" {
				defer func() {
					select {
					case <-release:
					default:
						close(release)
					}
				}()
			}
			require.NoError(t, b.Start())
			m := monitoring.Get(ctx)
			require.NotNil(t, m)
			require.Eventually(t, func() bool {
				h := m.OutboundsHistory("")
				for _, tag := range []string{"primary", "secondary"} {
					if h[tag] == nil || time.Since(h[tag].Time) < 10*time.Millisecond || !monitoring.Worked(h[tag].Delay, h[tag].IsFromCache) {
						return false
					}
				}
				return true
			}, 3*time.Second, 10*time.Millisecond)
			router := b.Router().(adapter.SiteRouter)
			for i := 0; i < 5; i++ { // as the DNS client and the connection manager do
				host := fmt.Sprintf("name%d.lab.invalid", i)
				route, routed := router.SiteOutbound(host, nil)
				require.True(t, routed)
				require.Equal(t, tc.route, route)
				m.ObserveRoute(host, route)
			}
			if tc.name == "history" {
				for i := 0; i < 5; i++ {
					m.ObserveDial("primary", fmt.Sprintf("name%d.lab.invalid", i), nil)
				}
			}
			for i := 0; i < 5; i++ {
				host := fmt.Sprintf("name%d.lab.invalid", i)
				if tc.name == "history" {
					m.ObserveDial("primary", host, context.DeadlineExceeded)
				} else {
					m.ObserveLookupFailure("primary", host, context.DeadlineExceeded)
				}
			}
			if tc.name == "reload" || tc.name == "history" {
				require.Eventually(t, func() bool { return count[0].Load() > 0 }, 2*time.Second, 10*time.Millisecond)
			}
			if tc.name == "reload" {
				updated := hParseOptions(t, ctx, strings.Replace(raw, `"failures":5`, `"failures":5,"disable_comparison":true`, 1))
				m.SetSchedule(*updated.Experimental.Monitoring)
				close(release)
			}
			leaked := func() bool { return count[1].Load() > 0 }
			if tc.name == "default" {
				require.Eventually(t, leaked, 4*time.Second, 10*time.Millisecond)
			} else {
				require.Never(t, leaked, 4*time.Second, 10*time.Millisecond)
			}
		})
	}
}
