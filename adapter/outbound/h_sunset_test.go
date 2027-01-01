package outbound_test

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/hiddify/sunset"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type sunsetTestOptions struct{ Watch bool }

// The manager gives each outbound a sunset.Subject in its context, and tells the app which
// compatibility paths the outbound takes, until it is removed.
func TestH_ManagerSunsetWarnings(t *testing.T) {
	change := &sunset.Change{ID: "test", WarnFrom: time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)}
	var uses bool
	registry := outbound.NewRegistry()
	outbound.Register[sunsetTestOptions](registry, "test", func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options sunsetTestOptions) (adapter.Outbound, error) {
		if options.Watch {
			sunset.Watch(ctx, change, func() bool { return uses })
		}
		return &managerTestOutbound{Adapter: outbound.NewAdapter("test", tag, []string{N.NetworkTCP}, nil)}, nil
	})
	manager := outbound.NewManager(registry, endpoint.NewRegistry(), option.OutboundReference{})
	create := func(tag string, watch bool) {
		require.NoError(t, manager.Create(context.Background(), nil, log.NewNOPFactory().Logger(), tag, "test", &sunsetTestOptions{Watch: watch}))
	}
	create("old-server", true)
	create("other", false)
	warned := change.WarnFrom.Add(time.Hour)

	require.Empty(t, adapter.SunsetWarnings(manager, "old-server", warned), "it does not take the old way yet")
	uses = true
	require.Empty(t, adapter.SunsetWarnings(manager, "old-server", change.WarnFrom.Add(-time.Hour)), "before WarnFrom")
	require.Equal(t, []*sunset.Change{change}, adapter.SunsetWarnings(manager, "old-server", warned))
	require.Empty(t, adapter.SunsetWarnings(manager, "other", warned))
	require.Empty(t, adapter.SunsetWarnings(manager, "missing", warned))

	require.NoError(t, manager.Remove("old-server"))
	require.Empty(t, adapter.SunsetWarnings(manager, "old-server", warned), "removed")
	create("old-server", false) // a new outbound under the tag that does not take it
	require.Empty(t, adapter.SunsetWarnings(manager, "old-server", warned))
}
