package monitoring

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"

	"github.com/stretchr/testify/require"
)

// carryingGroup is a balancer with connections open through its members, or none.
type carryingGroup struct {
	fakeGroup
	carries bool
}

func (g *carryingGroup) CarriesConnections(string) bool { return g.carries }

// A cycle's test that a working outbound with open connections misses is made again before it
// counts: the group hears of no failure, on which it would close them. A second miss counts, and so
// does the first of an outbound that carries nothing.
func TestH_MissedTestIsAskedAgainBeforeConnectionsClose(t *testing.T) {
	for _, c := range []struct {
		name          string
		carries       bool
		misses, tests int32
		fails         bool
	}{
		{"one miss", true, 1, 2, false},
		{"two misses", true, 9, 2, true},
		{"carries nothing", false, 9, 1, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			url, addr := noContentServer(t)
			var dials atomic.Int32
			proxy := &fakeOutbound{tag: "proxy", dial: dialTo(addr, func(context.Context) error {
				time.Sleep(5 * time.Millisecond) // a delay above 0 ms: 0 is untested
				if dials.Add(1) <= c.misses {
					return errRefused
				}
				return nil
			})}
			group := &carryingGroup{fakeGroup: fakeGroup{fakeOutbound: fakeOutbound{tag: "group"}, all: []string{"proxy"}}, carries: c.carries}
			m := newTestMonitor(t, nil, option.MonitoringOptions{
				Interval: badoption.Duration(time.Hour),
				URLs:     []string{url},
			}, proxy, group)
			require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
			setHistory(m, "proxy", 120, false, nil)
			done := make(chan struct{})
			go func() {
				defer close(done)
				m.executeTask(&testTask{outboundTag: "proxy", cycleID: 1})
			}()
			for running := true; running; {
				select {
				case <-done:
					running = false
				case <-time.After(5 * time.Millisecond):
				}
				if !c.fails {
					require.Less(t, m.OutboundsHistory("group")["proxy"].Delay, TimeoutDelay, "the group saw the miss as a failure")
					require.Less(t, m.OutboundsHistory("")["proxy"].Delay, TimeoutDelay, "the app saw it")
				}
			}
			require.Equal(t, c.tests, dials.Load())
			require.Equal(t, c.fails, lastResult(m).Delay >= TimeoutDelay)
			require.False(t, isTentative(m))
		})
	}
}
