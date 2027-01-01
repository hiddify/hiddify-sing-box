package monitoring

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/htest"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// A test still runs against the first URL, which does not answer, when the cycle goes on to the second: its failure is
// not the result of the second.
func TestH_ResultOfAnotherURLIsNotTaken(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(3 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	serverAddr := M.ParseSocksaddr(server.Listener.Addr().String())
	var once sync.Once
	dialing, release := make(chan struct{}), make(chan struct{})
	good := &fakeOutbound{tag: "good", dial: func(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
		if destination != serverAddr {
			once.Do(func() { close(dialing) }) // the lookup of its IP address dials too
			<-release
			return nil, errors.New("blocked")
		}
		return new(net.Dialer).DialContext(ctx, network, destination.String())
	}}
	m := newTestMonitor(t, nil, option.MonitoringOptions{URLs: []string{"http://127.0.0.1:1/blocked", server.URL + "/generate_204"}}, good)
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	go m.executeTask(&testTask{outboundTag: "good", priority: true})
	<-dialing

	m.currentLinkIndex.Store(1)
	results := make(chan testOutcome, 1)
	m.executeTask(&testTask{outboundTag: "good", cycleID: 1, resultCh: results})
	time.Sleep(50 * time.Millisecond)
	close(release)
	select {
	case result := <-results:
		require.NoError(t, result.err)
	case <-time.After(5 * time.Second):
		t.Fatal("no result")
	}
}

// A cycle of proxies that are all down, while the others were not due, tried every URL and left the tests on another one
// than that which works for the others.
func TestH_DeadProxiesDoNotChangeTheURL(t *testing.T) {
	m := newTestMonitor(t, nil, option.MonitoringOptions{URLs: []string{"http://127.0.0.1:1/blocked", "http://127.0.0.1:2/works"}}, &fakeOutbound{tag: "bad"})
	require.NoError(t, htest.Start(m, adapter.StartStateInitialize))
	m.workerWG.Add(1)
	go m.workerLoop()
	m.currentLinkIndex.Store(1)
	require.False(t, m.runCycle())
	require.EqualValues(t, 1, m.currentLinkIndex.Load())
}
