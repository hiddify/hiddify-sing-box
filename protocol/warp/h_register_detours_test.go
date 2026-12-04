package warp

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	"github.com/stretchr/testify/require"
)

type hTaggedOutbound struct {
	adapter.Outbound
	tag string
}

func (o *hTaggedOutbound) Tag() string  { return o.tag }
func (o *hTaggedOutbound) Type() string { return "tagged" }

// hHeldOutbound is a lazy outbound that records whether it is held.
type hHeldOutbound struct {
	adapter.HeldLazy
	tag   string
	holds int
}

func (o *hHeldOutbound) Tag() string { return o.tag }
func (o *hHeldOutbound) Held() bool  { return o.holds > 0 }
func (o *hHeldOutbound) Hold() (adapter.Outbound, func(), error) {
	o.holds++
	return o, func() { o.holds-- }, nil
}

func hTags(outbounds []adapter.Outbound) []string {
	tags := make([]string, len(outbounds))
	for i, outbound := range outbounds {
		tags[i] = outbound.Tag()
	}
	return tags
}

// A device is registered through the outbounds that answer their ping first, the fastest first,
// also the ones that rest (their last good ping counts), then the others in their own order.
func TestH_WARPRegistersThroughThePingedFirst(t *testing.T) {
	var outbounds []adapter.Outbound
	for _, tag := range []string{"direct", "untested", "slow", "failed-now", "fast", "never"} {
		outbounds = append(outbounds, &hTaggedOutbound{tag: tag})
	}
	histories := map[string]*adapter.URLTestHistory{
		"untested":   {},
		"slow":       {Delay: 900},
		"failed-now": {LastGood: 300, Error: "timeout"},
		"fast":       {Delay: 80},
		"never":      {Error: "timeout"},
	}
	require.Equal(t, []string{"fast", "failed-now", "slow", "direct", "untested", "never"}, hTags(byPing(outbounds, histories)))
	require.Equal(t, []string{"direct", "untested", "slow", "failed-now", "fast", "never"}, hTags(outbounds), "the box's list is left as it is")
	require.Equal(t, hTags(outbounds), hTags(byPing(outbounds, nil)), "without a monitoring, the box's order")
}

// A lazy outbound is held awake while a registration goes through it, and let go after: it rests
// again as any lazy outbound left idle.
func TestH_WARPRegisterHoldsALazyOutboundAwake(t *testing.T) {
	lazy := &hHeldOutbound{tag: "resting"}
	heldDuring := false
	err := registerThrough(lazy, func(dialer N.Dialer) error {
		heldDuring = lazy.Held()
		require.Same(t, lazy, dialer)
		return nil
	})
	require.NoError(t, err)
	require.True(t, heldDuring, "held while it registers")
	require.False(t, lazy.Held(), "let go after")

	plain := &hTaggedOutbound{tag: "plain"}
	called := false
	require.NoError(t, registerThrough(plain, func(dialer N.Dialer) error { called = true; return nil }))
	require.True(t, called)
}

// hWay is an outbound or endpoint that registration goes through: it records the attempt and
// fails with its error, or succeeds without one.
type hWay struct {
	adapter.Endpoint
	tag   string
	err   error
	tried *[]string
}

func (w *hWay) Tag() string  { return w.tag }
func (w *hWay) Type() string { return "fake" }
func (w *hWay) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	*w.tried = append(*w.tried, w.tag)
	return nil, w.err
}

type hWayOutbounds struct {
	adapter.OutboundManager
	outbounds []adapter.Outbound
}

func (m *hWayOutbounds) Outbounds() []adapter.Outbound { return m.outbounds }
func (m *hWayOutbounds) Outbound(tag string) (adapter.Outbound, bool) {
	for _, outbound := range m.outbounds {
		if outbound.Tag() == tag {
			return outbound, true
		}
	}
	return nil, false
}

type hWayEndpoints struct {
	adapter.EndpointManager
	endpoints []adapter.Endpoint
}

func (m *hWayEndpoints) Endpoints() []adapter.Endpoint { return m.endpoints }

// A device registers through the endpoints too (a WireGuard endpoint, or another WARP, may be the
// only way out), never through the WARP that registers, and the profile's detour once. When no
// way gets through, the error names each with why it failed: it said why the first one did, and
// nothing of the others.
func TestH_WARPRegistersThroughEveryWay(t *testing.T) {
	var tried []string
	timeout := errors.New("TLS handshake timeout")
	way := func(tag string, err error) *hWay { return &hWay{tag: tag, err: err, tried: &tried} }
	fragment, proxy, direct := way("direct-fragment", timeout), way("proxy", errors.New("i/o timeout")), way("direct", timeout)
	self, other := way("warp-tag", errors.New("not expected")), way("wireguard", timeout)
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), &hWayOutbounds{outbounds: []adapter.Outbound{proxy, fragment, direct}})
	ctx = service.ContextWith[adapter.EndpointManager](ctx, &hWayEndpoints{endpoints: []adapter.Endpoint{self, other}})

	register := func(dialer N.Dialer) error {
		_, err := dialer.DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("api.cloudflareclient.com:443"))
		return err
	}
	err := withWARPAPI(ctx, "warp-tag", &option.WARPProfile{Detour: "direct-fragment"}, register)
	require.Equal(t, []string{"direct-fragment", "proxy", "direct", "wireguard"}, tried)
	require.EqualError(t, err, "no way reached the WARP API (4 tried): direct-fragment, direct, wireguard: TLS handshake timeout; proxy: i/o timeout")
	require.ErrorIs(t, err, timeout)

	// the first way that works ends it
	tried = nil
	other.err = nil
	require.NoError(t, withWARPAPI(ctx, "warp-tag", &option.WARPProfile{Detour: "direct-fragment"}, register))
	require.Equal(t, []string{"direct-fragment", "proxy", "direct", "wireguard"}, tried)

	// one way alone fails with its own error
	tried = nil
	alone := service.ContextWith[adapter.OutboundManager](context.Background(), &hWayOutbounds{outbounds: []adapter.Outbound{fragment}})
	require.Equal(t, timeout, withWARPAPI(alone, "warp-tag", &option.WARPProfile{Detour: "direct-fragment"}, register))
}
