//go:build with_bond

package bond

import (
	"context"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type hLeg struct {
	outbound.Adapter
	N.Dialer
	keep            bool
	closed, updated int
}

func (l *hLeg) SetKeepIdleConnections(keep bool)     { l.keep = keep }
func (l *hLeg) CloseIdleConnections()                { l.closed++ }
func (l *hLeg) InterfaceUpdated(ctx context.Context) { l.updated++ }

// What the managers tell and ask the bond reaches its legs: they stayed on the connection of the
// old network after a network change, and their detour counted as unused.
func TestH_LegsHearTheManagers(t *testing.T) {
	var legs []*hLeg
	registry := outbound.NewRegistry()
	outbound.Register[option.SOCKSOutboundOptions](registry, "leg", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, options option.SOCKSOutboundOptions) (adapter.Outbound, error) {
		leg := &hLeg{Adapter: outbound.NewAdapterWithDialerOptions("leg", tag, []string{N.NetworkTCP}, options.DialerOptions)}
		legs = append(legs, leg)
		return leg, nil
	})
	ctx := service.ContextWith[adapter.OutboundRegistry](context.Background(), registry)
	legOptions := &option.SOCKSOutboundOptions{}
	legOptions.Detour = option.OutboundReference{Tag: "hop"}
	legOptions.DomainResolver = &option.DomainResolveOptions{Server: "resolver"}
	created, err := NewOutbound(ctx, nil, log.NewNOPFactory().Logger(), "bond", option.BondOutboundOptions{Outbounds: []option.BondOutbound{{
		Outbound: option.Outbound{Type: "leg", Options: legOptions}, Count: 2, DownloadRatio: 50, UploadRatio: 50,
	}}})
	require.NoError(t, err)
	require.Len(t, legs, 2)

	referrer, isReferrer := created.(adapter.Referrer)
	require.True(t, isReferrer)
	outbounds, dnsServers := referrer.References()
	require.Contains(t, outbounds, "hop")
	require.Contains(t, dnsServers, "resolver")

	keeper, isKeeper := created.(adapter.IdleConnectionKeeper)
	require.True(t, isKeeper)
	keeper.SetKeepIdleConnections(true)
	keeper.CloseIdleConnections()
	listener, isListener := created.(adapter.InterfaceUpdateListener)
	require.True(t, isListener)
	listener.InterfaceUpdated(ctx)
	for _, leg := range legs {
		require.True(t, leg.keep)
		require.Equal(t, 1, leg.closed)
		require.Equal(t, 1, leg.updated)
	}
}

// hSimpleLeg has only some of the old start and close methods, as dnstt, soar, trusttunnel and others.
type hSimpleLeg struct {
	outbound.Adapter
	N.Dialer
	calls []string
}

func (l *hSimpleLeg) PostStart() error { l.calls = append(l.calls, "post-start"); return nil }
func (l *hSimpleLeg) Close() error     { l.calls = append(l.calls, "close"); return nil }

// A leg is started and closed as the outbound would be outside of a bond, whichever methods it has; and closed, once,
// too when the bond never started.
func TestH_LegsStartAndClose(t *testing.T) {
	for _, started := range []bool{true, false} {
		var leg *hSimpleLeg
		registry := outbound.NewRegistry()
		outbound.Register[option.SOCKSOutboundOptions](registry, "leg", func(_ context.Context, _ adapter.Router, _ log.ContextLogger, tag string, _ option.SOCKSOutboundOptions) (adapter.Outbound, error) {
			leg = &hSimpleLeg{Adapter: outbound.NewAdapter("leg", tag, []string{N.NetworkTCP}, nil)}
			return leg, nil
		})
		ctx := service.ContextWith[adapter.OutboundRegistry](context.Background(), registry)
		logger := log.NewNOPFactory().Logger()
		created, err := NewOutbound(ctx, nil, logger, "bond", option.BondOutboundOptions{Outbounds: []option.BondOutbound{{
			Outbound: option.Outbound{Type: "leg", Options: &option.SOCKSOutboundOptions{}}, DownloadRatio: 100, UploadRatio: 100,
		}}})
		require.NoError(t, err)
		scope := adapter.NewScope(ctx, logger)
		if !started {
			require.NoError(t, adapter.CloseLate(scope, created))
			require.Equal(t, []string{"close"}, leg.calls)
			continue
		}
		require.NoError(t, adapter.StartLate(scope, "bond", created))
		require.Equal(t, []string{"post-start"}, leg.calls)
		require.NoError(t, adapter.CloseLate(scope, created))
		require.Equal(t, []string{"post-start", "close"}, leg.calls)
	}
}
