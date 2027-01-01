package route

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type hIdleOutbound struct {
	adapter.Outbound
	closed int
}

func (o *hIdleOutbound) CloseIdleConnections() { o.closed++ }

type hIdleOutbounds struct {
	adapter.OutboundManager
	list []adapter.Outbound
}

func (m hIdleOutbounds) Outbounds() []adapter.Outbound { return m.list }

type hNoTransports struct{ adapter.DNSTransportManager }

func (hNoTransports) Transports() []adapter.DNSTransport { return nil }

// The proxies of a profile are lazy outbounds, which are no adapter.IdleConnectionKeeper: the sleep of the device has to
// reach them too (hiddify-app#3198).
func TestH_SleepReachesLazyOutbounds(t *testing.T) {
	outbound := &hIdleOutbound{}
	_, isKeeper := any(outbound).(adapter.IdleConnectionKeeper)
	require.False(t, isKeeper)
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), hIdleOutbounds{list: []adapter.Outbound{outbound}})
	ctx = service.ContextWith[adapter.DNSTransportManager](ctx, hNoTransports{})
	(&ReferenceManager{ctx: ctx}).CloseIdleConnections()
	require.Equal(t, 1, outbound.closed)
}
