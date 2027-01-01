package outbound_test

import (
	"context"
	"runtime"
	"slices"
	"testing"
	"time"
	"weak"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/adapter/endpoint"
	"github.com/sagernet/sing-box/adapter/outbound"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	N "github.com/sagernet/sing/common/network"

	"github.com/stretchr/testify/require"
)

type managerTestOptions struct {
	Dependencies []string
}

type managerTestOutbound struct {
	outbound.Adapter
	N.Dialer
	events *[]string
}

func (o *managerTestOutbound) Start(stage adapter.StartStage, scope *adapter.Scope) error {
	*o.events = append(*o.events, stage.String()+" "+o.Tag())
	if stage == adapter.StartStateInitialize {
		scope.Add(func() error {
			*o.events = append(*o.events, "close "+o.Tag())
			return nil
		})
	}
	return nil
}

func newTestManager(t *testing.T, events *[]string) (*outbound.Manager, *adapter.Scope) {
	t.Helper()
	registry := outbound.NewRegistry()
	outbound.Register[managerTestOptions](registry, "test", func(ctx context.Context, router adapter.Router, logger log.ContextLogger, tag string, options managerTestOptions) (adapter.Outbound, error) {
		return &managerTestOutbound{Adapter: outbound.NewAdapter("test", tag, []string{N.NetworkTCP}, options.Dependencies), events: events}, nil
	})
	manager := outbound.NewManager(registry, endpoint.NewRegistry(), option.OutboundReference{})
	scope := adapter.NewScope(context.Background(), log.NewNOPFactory().Logger())
	t.Cleanup(func() { _ = scope.Close() })
	return manager, scope
}

func createTestOutbound(t *testing.T, manager *outbound.Manager, tag string, dependencies ...string) {
	t.Helper()
	require.NoError(t, manager.Create(context.Background(), nil, log.NewNOPFactory().Logger(), tag, "test", &managerTestOptions{Dependencies: dependencies}))
}

func startTestManager(t *testing.T, manager *outbound.Manager, scope *adapter.Scope) {
	t.Helper()
	for _, stage := range adapter.ListStartStages {
		require.NoError(t, manager.Start(stage, scope))
	}
}

// The order of the start is the dependencies', decided when the manager is initialized, and also
// that of what was created or removed between then and the start.
func TestH_ManagerStartsInDependencyOrder(t *testing.T) {
	var events []string
	manager, scope := newTestManager(t, &events)
	createTestOutbound(t, manager, "front", "back")
	createTestOutbound(t, manager, "gone")
	createTestOutbound(t, manager, "back")
	require.NoError(t, manager.Initialize(nil))
	require.NoError(t, manager.Remove("gone"))
	createTestOutbound(t, manager, "first", "late")
	createTestOutbound(t, manager, "late")
	startTestManager(t, manager, scope)
	starts := slices.DeleteFunc(slices.Clone(events), func(event string) bool { return event[:6] != "start " })
	require.Len(t, starts, 4, "the removed one is not started")
	require.Less(t, slices.Index(starts, "start back"), slices.Index(starts, "start front"))
	require.Less(t, slices.Index(starts, "start late"), slices.Index(starts, "start first"))

	// a dependency that is not there is an error of the start that finds it
	events = nil
	manager, scope = newTestManager(t, &events)
	createTestOutbound(t, manager, "a")
	require.NoError(t, manager.Initialize(nil))
	createTestOutbound(t, manager, "b", "missing")
	require.ErrorContains(t, manager.Start(adapter.StartStateInitialize, scope), "dependency[missing] not found for outbound[b]")
}

// Once started, the manager no longer needs the order it started the outbounds in, and must not
// keep it: it holds every outbound of the start, so one that a hot reload removed or replaced
// stayed in memory, closed, for as long as the box ran.
func TestH_ManagerLetsGoOfRemovedOutbounds(t *testing.T) {
	var events []string
	manager, scope := newTestManager(t, &events)
	createTestOutbound(t, manager, "keep")
	createTestOutbound(t, manager, "removed")
	createTestOutbound(t, manager, "replaced")
	require.NoError(t, manager.Initialize(nil))
	startTestManager(t, manager, scope)
	weakOf := func(tag string) weak.Pointer[managerTestOutbound] {
		found, loaded := manager.Outbound(tag)
		require.True(t, loaded)
		return weak.Make(found.(*managerTestOutbound))
	}
	removed, replaced, keep := weakOf("removed"), weakOf("replaced"), weakOf("keep")

	events = nil
	require.NoError(t, manager.RemoveForReload("removed"))
	createTestOutbound(t, manager, "replaced")
	require.Equal(t, []string{
		"close removed",
		"initialize replaced", "start replaced", "post-start replaced", "finish-start replaced",
		"close replaced",
	}, events, "the new one starts before the old one closes")
	require.Eventually(t, func() bool {
		runtime.GC()
		return removed.Value() == nil && replaced.Value() == nil
	}, 5*time.Second, 10*time.Millisecond, "the manager, or its scope, still holds an outbound it closed")
	require.NotNil(t, keep.Value())
	runtime.KeepAlive(manager)
	runtime.KeepAlive(scope)
}
