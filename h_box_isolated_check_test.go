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
	"github.com/sagernet/sing-box/common/monitoring"
	"github.com/sagernet/sing-box/include"
	"github.com/stretchr/testify/require"
)

func TestH_FailureCheckComparison(t *testing.T) {
	for _, tc := range []struct{ name, setting string }{
		{"default", ""}, {"isolated", `,"disable_comparison":true`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var count [2]atomic.Int32
			proxy := func(i int) int {
				s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if strings.HasSuffix(r.Host, ".lab.invalid:443") {
						count[i].Add(1)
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
 "route":{"rules":[{"domain_suffix":["lab.invalid"],"outbound":"primary"}]},
 "outbounds":[{"type":"http","tag":"primary","server":"127.0.0.1","server_port":%d},
 {"type":"http","tag":"secondary","server":"127.0.0.1","server_port":%d}]}`, tc.setting, proxy(0), proxy(1))
			ctx := include.Context(context.Background())
			b, err := box.New(box.Options{Context: ctx, Options: hParseOptions(t, ctx, raw)})
			require.NoError(t, err)
			defer b.Close()
			require.NoError(t, b.Start())
			m := monitoring.Get(ctx)
			require.NotNil(t, m)
			require.Eventually(t, func() bool {
				h := m.OutboundsHistory("")
				for _, tag := range []string{"primary", "secondary"} {
					if h[tag] == nil || !monitoring.Worked(h[tag].Delay, h[tag].IsFromCache) {
						return false
					}
				}
				return true
			}, 3*time.Second, 10*time.Millisecond)
			for i := 0; i < 5; i++ {
				m.ObserveLookupFailure("primary", fmt.Sprintf("name%d.lab.invalid", i), context.DeadlineExceeded)
			}
			leaked := func() bool { return count[1].Load() > 0 }
			if tc.setting == "" {
				require.Eventually(t, leaked, 4*time.Second, 10*time.Millisecond)
			} else {
				require.Never(t, leaked, 500*time.Millisecond, 10*time.Millisecond)
			}
		})
	}
}
