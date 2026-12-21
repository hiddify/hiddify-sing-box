package warp

import (
	"context"
	"errors"
	"fmt"
	"net"
	"testing"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// hGroupWay is a group (a balancer) whose members are WARP endpoints: it dials one and says why
// it failed, as the balancer does.
type hGroupWay struct {
	adapter.Outbound
	tag     string
	members []adapter.Endpoint
}

func (g *hGroupWay) Tag() string  { return g.tag }
func (g *hGroupWay) Type() string { return "balancer" }
func (g *hGroupWay) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	var errs []error
	for _, member := range g.members {
		_, err := member.DialContext(ctx, network, destination)
		errs = append(errs, E.Cause(err, member.Tag()))
	}
	return nil, errors.Join(errs...)
}

// Several WARP endpoints that cannot register try each other as ways to the WARP API. Each one's
// dial said why its own last attempt failed, and that attempt held the others' dial errors, which
// held their last attempts, the asking endpoint's too: every retry took in the others' whole
// errors, and one message reached megabytes, the memory gigabytes, until Android killed the app
// (hiddify-app#2874). The error of a registration stays the same size, retry after retry.
func TestH_WARPRegistrationErrorDoesNotNestOtherWARPs(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	hDirectDialer(t, &hRecordingDialer{})
	ctx := hTestContext(t)
	var endpoints []*WARPEndpoint
	for _, tag := range []string{"warp", "warp_in_warp", "local"} {
		ep, err := NewWARPEndpoint(ctx, nil, hLogger(), tag, option.WARPEndpointOptions{})
		require.NoError(t, err)
		endpoints = append(endpoints, ep.(*WARPEndpoint))
		ep.(*WARPEndpoint).registering.Store(true)
	}
	group := &hGroupWay{tag: "lowest", members: []adapter.Endpoint{endpoints[0], endpoints[1], endpoints[2]}}
	ctx = service.ContextWith[adapter.OutboundManager](ctx, &hWayOutbounds{outbounds: []adapter.Outbound{group}})
	ctx = service.ContextWith[adapter.EndpointManager](ctx, &hWayEndpoints{endpoints: []adapter.Endpoint{endpoints[0], endpoints[1], endpoints[2]}})

	profile := &option.WARPProfile{PrivateKey: key.String()}
	var sizes []int
	for round := 0; round < 5; round++ {
		for _, ep := range endpoints {
			_, err := GetWarpProfile(ctx, ep.tag, profile)
			require.Error(t, err)
			ep.attemptError.Set(E.Cause(err, "register WARP masque device"))
		}
		_, err := endpoints[0].DialContext(context.Background(), N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
		require.EqualError(t, err, "WARP is not connected yet, registering a device")
		require.ErrorContains(t, endpoints[0].StatusError(), "register WARP masque device: no way reached the WARP API")
		sizes = append(sizes, len(endpoints[0].StatusError().Error()))
	}
	for round := 2; round < len(sizes); round++ {
		require.Equal(t, sizes[1], sizes[round], "the error grew between retries: %v", sizes)
	}
	require.Less(t, sizes[len(sizes)-1], 2048, "sizes: %v", sizes)
	for _, ep := range endpoints {
		require.NoError(t, ep.Close())
	}
}

// hFormattingWay is a way to the WARP API that says why it failed in its own words: it formats the
// error of the endpoint it dialed into its text, as a detour or a group of another kind may, so the
// error's type is gone.
type hFormattingWay struct {
	adapter.Outbound
	tag    string
	member adapter.Endpoint
}

func (g *hFormattingWay) Tag() string  { return g.tag }
func (g *hFormattingWay) Type() string { return "wireguard" }
func (g *hFormattingWay) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	_, err := g.member.DialContext(ctx, network, destination)
	return nil, fmt.Errorf("dial through %s: %v", g.member.Tag(), err)
}

// The registration errors of WARP endpoints that reach the WARP API through each other stay the
// same size, also when a way formats a WARP endpoint's dial error into its own text: a dial error
// held the endpoint's last attempt, and only an error that kept its type had it dropped, so through
// such a way the errors still nested and grew each retry.
func TestH_WARPRegistrationErrorDoesNotNestThroughFormattedErrors(t *testing.T) {
	key, err := wgtypes.GeneratePrivateKey()
	require.NoError(t, err)
	hDirectDialer(t, &hRecordingDialer{})
	ctx := hTestContext(t)
	var endpoints []*WARPEndpoint
	var ways []adapter.Outbound
	for _, tag := range []string{"warp", "warp_in_warp"} {
		ep, err := NewWARPEndpoint(ctx, nil, hLogger(), tag, option.WARPEndpointOptions{})
		require.NoError(t, err)
		endpoints = append(endpoints, ep.(*WARPEndpoint))
		ep.(*WARPEndpoint).registering.Store(true)
		ways = append(ways, &hFormattingWay{tag: "via_" + tag, member: ep.(*WARPEndpoint)})
	}
	ctx = service.ContextWith[adapter.OutboundManager](ctx, &hWayOutbounds{outbounds: ways})
	ctx = service.ContextWith[adapter.EndpointManager](ctx, &hWayEndpoints{})

	profile := &option.WARPProfile{PrivateKey: key.String()}
	var sizes []int
	for round := 0; round < 5; round++ {
		for _, ep := range endpoints {
			_, err := GetWarpProfile(ctx, ep.tag, profile)
			require.Error(t, err)
			ep.attemptError.Set(E.Cause(err, "register WARP masque device"))
		}
		sizes = append(sizes, len(endpoints[0].attemptError.Get().Error()))
	}
	for round := 2; round < len(sizes); round++ {
		require.Equal(t, sizes[1], sizes[round], "the error grew between retries: %v", sizes)
	}
	require.Less(t, sizes[len(sizes)-1], 2048, "sizes: %v", sizes)
	for _, ep := range endpoints {
		require.NoError(t, ep.Close())
	}
}
