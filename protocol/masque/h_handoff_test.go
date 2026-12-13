package masque

import (
	"context"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/masque"
	"github.com/sagernet/sing/common/json/badoption"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"
	"github.com/stretchr/testify/require"
)

// A handshake_detour moves an HTTP/3 connection: with HTTP/2 alone it cannot work and fails at
// load; h3 and auto load. Negative times fail too.
func TestH_HandoffValidation(t *testing.T) {
	withDetour := func(change func(*option.MASQUEOutboundOptions)) option.MASQUEOutboundOptions {
		var options option.MASQUEOutboundOptions
		options.HandshakeDetour = "abroad"
		change(&options)
		return options
	}
	require.NoError(t, ValidateConnectOptions(option.MASQUEOutboundOptions{}))
	require.NoError(t, ValidateConnectOptions(withDetour(func(o *option.MASQUEOutboundOptions) { o.VHTTP = masque.ModeHTTP3 })))
	require.NoError(t, ValidateConnectOptions(withDetour(func(o *option.MASQUEOutboundOptions) {})))
	require.NoError(t, ValidateConnectOptions(withDetour(func(o *option.MASQUEOutboundOptions) { o.VHTTP = masque.ModeAuto })))
	require.NoError(t, ValidateConnectOptions(withDetour(func(o *option.MASQUEOutboundOptions) {
		o.HandoffSettle = badoption.Duration(-1) // no settle
	})))
	err := ValidateConnectOptions(withDetour(func(o *option.MASQUEOutboundOptions) { o.VHTTP = masque.ModeHTTP2 }))
	require.ErrorContains(t, err, "handshake_detour")
	require.ErrorContains(t, err, `vhttp "h2"`)
	require.ErrorContains(t, ValidateConnectOptions(withDetour(func(o *option.MASQUEOutboundOptions) { o.UseHTTP2 = true })), "handshake_detour")
	// without handshake_detour, h2 keeps loading
	require.NoError(t, ValidateConnectOptions(option.MASQUEOutboundOptions{VHTTP: masque.ModeHTTP2}))
	for _, change := range []func(*option.MASQUEOutboundOptions){
		func(o *option.MASQUEOutboundOptions) { o.HandshakeDetourTimeout = badoption.Duration(-time.Second) },
		func(o *option.MASQUEOutboundOptions) { o.HandoffTimeout = badoption.Duration(-time.Second) },
		func(o *option.MASQUEOutboundOptions) { o.HandoffTry = badoption.Duration(-time.Second) },
	} {
		require.ErrorContains(t, ValidateConnectOptions(withDetour(change)), "cannot be negative")
	}
}

// The tunnel cannot make its handshake through itself.
func TestH_HandoffNotThroughItself(t *testing.T) {
	var options option.MASQUEOutboundOptions
	options.HandshakeDetour = "warp"
	_, err := newWARPOutbound(context.Background(), log.NewNOPFactory().Logger(), "warp", options, nil, M.Socksaddr{}, "")
	require.ErrorContains(t, err, "handshake_detour cannot be the tunnel itself")
}

// The options become the transport's handoff, with the times as given (zero is the transport's
// default); no handshake_detour is no handoff.
func TestH_HandoffOptions(t *testing.T) {
	logger := log.NewNOPFactory().Logger()
	require.False(t, tunnelHandoff(context.Background(), logger, option.MASQUEOutboundOptions{}).Enabled())
	var options option.MASQUEOutboundOptions
	options.HandshakeDetour = "abroad"
	options.HandshakeDetourTimeout = badoption.Duration(7 * time.Second)
	options.HandoffTimeout = badoption.Duration(8 * time.Second)
	options.HandoffTry = badoption.Duration(time.Second)
	options.HandoffSettle = badoption.Duration(-1)
	handoff := tunnelHandoff(context.Background(), logger, options)
	require.True(t, handoff.Enabled())
	require.Equal(t, "abroad", handoff.DetourName)
	require.Equal(t, 7*time.Second, handoff.HandshakeTimeout)
	require.Equal(t, 8*time.Second, handoff.Timeout)
	require.Equal(t, time.Second, handoff.Try)
	require.Equal(t, time.Duration(-1), handoff.Settle)
}

type hHandoffOutbound struct {
	adapter.Outbound
	tag      string
	networks []string
}

func (o *hHandoffOutbound) Tag() string       { return o.tag }
func (o *hHandoffOutbound) Type() string      { return "test" }
func (o *hHandoffOutbound) Network() []string { return o.networks }

type hHandoffManager struct {
	adapter.OutboundManager
	outbounds map[string]adapter.Outbound
}

func (m *hHandoffManager) Outbound(tag string) (adapter.Outbound, bool) {
	outbound, loaded := m.outbounds[tag]
	return outbound, loaded
}

// The detour is looked up at connect time: a missing tag, or an outbound without UDP, fails the
// connect with the reason; an outbound that carries UDP is the detour.
func TestH_HandoffDetourLookup(t *testing.T) {
	udp := &hHandoffOutbound{tag: "abroad", networks: []string{N.NetworkTCP, N.NetworkUDP}}
	tcpOnly := &hHandoffOutbound{tag: "tcp-only", networks: []string{N.NetworkTCP}}
	manager := &hHandoffManager{outbounds: map[string]adapter.Outbound{"abroad": udp, "tcp-only": tcpOnly}}
	ctx := service.ContextWith[adapter.OutboundManager](context.Background(), manager)
	logger := log.NewNOPFactory().Logger()
	lookup := func(tag string) (N.Dialer, error) {
		var options option.MASQUEOutboundOptions
		options.HandshakeDetour = tag
		return tunnelHandoff(ctx, logger, options).Detour(context.Background())
	}
	detour, err := lookup("abroad")
	require.NoError(t, err)
	require.Same(t, udp, detour)
	_, err = lookup("missing")
	require.ErrorContains(t, err, "outbound not found: missing")
	_, err = lookup("tcp-only")
	require.ErrorContains(t, err, "does not carry UDP")
	// an outbound added after the tunnel is found at the next connect
	manager.outbounds["late"] = &hHandoffOutbound{tag: "late", networks: []string{N.NetworkUDP}}
	_, err = lookup("late")
	require.NoError(t, err)
}
