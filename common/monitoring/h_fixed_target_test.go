package monitoring

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// fixedTargetOutbound is a DNS tunnel whose server sends every connection to a SOCKS server.
type fixedTargetOutbound struct {
	fakeOutbound
}

func (f *fixedTargetOutbound) FixedTarget() bool { return true }

// socksTarget is a connection to a SOCKS server: it closes at the first bytes that are not a SOCKS
// greeting, as at an HTTP request.
func socksTarget() net.Conn {
	client, server := net.Pipe()
	go func() {
		buf := make([]byte, 1)
		_, _ = server.Read(buf)
		_ = server.Close()
	}()
	return client
}

func fixedTargetMonitor(t *testing.T, tunnel *fixedTargetOutbound, more ...adapter.Outbound) *OutboundMonitoring {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(3 * time.Millisecond) // a 0 ms delay would read as "not measured"
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(server.Close)
	m := newTestMonitor(t, nil, option.MonitoringOptions{
		Interval:       badoption.Duration(time.Hour),
		Workers:        2,
		URLs:           []string{server.URL + "/generate_204"},
		URLTestTimeout: badoption.Duration(time.Second),
	}, append([]adapter.Outbound{tunnel}, more...)...)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	require.NoError(t, htest.Start(m, adapter.StartStatePostStart))
	return m
}

// A tunnel to a fixed target that serves only as a detour is tested by opening a connection, not
// by a URL test, which its SOCKS server closed with EOF however well the tunnel worked; the
// SOCKS outbound in front of it is URL tested as before.
func TestH_MonitoringFixedTargetDetourTestedByConnection(t *testing.T) {
	var dialer net.Dialer
	var tunnelWorks atomic.Bool
	tunnelWorks.Store(true)
	tunnel := &fixedTargetOutbound{fakeOutbound{tag: "dnstt §hide§", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if !tunnelWorks.Load() {
			return nil, errors.New("none of the 3 resolvers passed the test")
		}
		return socksTarget(), nil
	}}}
	socks := &fakeOutbound{tag: "socks", deps: []string{"dnstt §hide§"}, dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		return dialer.DialContext(ctx, network, destination.String()) // the whole path works
	}}
	m := fixedTargetMonitor(t, tunnel, socks)

	delay := func(tag string) uint16 { return m.getUrlTest(tag).Delay }
	worked := func(tag string) bool { return delay(tag) > 0 && delay(tag) < TimeoutDelay }
	require.Eventually(t, func() bool { return worked("dnstt §hide§") && worked("socks") }, 8*time.Second, 10*time.Millisecond)
	require.Nil(t, m.getUrlTest("dnstt §hide§").IpInfo, "no IP lookup through the tunnel alone")

	tunnelWorks.Store(false)
	require.NoError(t, m.TestNow("dnstt §hide§"))
	require.Eventually(t, func() bool { return delay("dnstt §hide§") == TimeoutDelay }, 8*time.Second, 10*time.Millisecond)
	require.Contains(t, m.getUrlTest("dnstt §hide§").Error, "none of the 3 resolvers passed the test", "the tunnel says why")
}

// One that a group lists is URL tested still: the group sends any connection through it, which
// its SOCKS server refuses.
func TestH_MonitoringFixedTargetInGroupURLTested(t *testing.T) {
	tunnel := &fixedTargetOutbound{fakeOutbound{tag: "dnstt", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		return socksTarget(), nil
	}}}
	sel := &fakeGroup{fakeOutbound: fakeOutbound{tag: "select", deps: []string{"dnstt"}}, all: []string{"dnstt"}}
	sel.selected = tunnel
	m := fixedTargetMonitor(t, tunnel, sel)

	require.Eventually(t, func() bool { return m.getUrlTest("dnstt").Delay == TimeoutDelay }, 8*time.Second, 10*time.Millisecond)
}

func TestH_URLDestination(t *testing.T) {
	require.Equal(t, "example.com:80", urlDestination("http://example.com/generate_204").String())
	require.Equal(t, "example.com:443", urlDestination("https://example.com/").String())
	require.Equal(t, "127.0.0.1:8080", urlDestination("http://127.0.0.1:8080/x").String())
}
