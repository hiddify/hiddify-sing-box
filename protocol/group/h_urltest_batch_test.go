package group

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/urltest"
	"github.com/sagernet/sing-box/log"
	M "github.com/sagernet/sing/common/metadata"

	"github.com/stretchr/testify/require"
)

// hFailingOutbound fails each dial once wait is closed.
type hFailingOutbound struct {
	hHangingOutbound
	wait   chan struct{}
	failed chan struct{}
}

func (h *hFailingOutbound) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	<-h.wait
	defer func() { h.failed <- struct{}{} }()
	return nil, errors.New("refused")
}

// A result that came after an outbound's test failed stays when the run ends.
func TestH_URLTestRunKeepsNewerResult(t *testing.T) {
	history := urltest.NewHistoryStorage()
	now, later := make(chan struct{}), make(chan struct{})
	close(now)
	first := &hFailingOutbound{hHangingOutbound{tag: "first"}, now, make(chan struct{}, 9)}
	slow := &hFailingOutbound{hHangingOutbound{tag: "slow"}, later, make(chan struct{}, 9)}
	history.StoreURLTestHistory("slow", &adapter.URLTestHistory{Time: time.Now(), Delay: 50})
	done := make(chan struct{})
	go func() {
		URLTestOutbounds(context.Background(), nil, history, log.NewNOPFactory().Logger(), []adapter.Outbound{first, slow}, "http://example.com/", time.Minute, true)
		close(done)
	}()
	<-first.failed
	time.Sleep(100 * time.Millisecond) // the failure is noted
	history.StoreURLTestHistory("first", &adapter.URLTestHistory{Time: time.Now(), Delay: 70})
	close(later)
	<-done
	require.EqualValues(t, 70, history.LoadURLTestHistory("first").Delay)
	require.EqualValues(t, urltest.FailedDelay, history.LoadURLTestHistory("slow").Delay)
}
