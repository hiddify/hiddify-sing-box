package transport

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/dialer"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/service"

	mDNS "github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// hSlowOutbound takes connect to reach its own server, and counts the connections it opens.
type hSlowOutbound struct {
	adapter.Outbound
	tag     string
	typ     string
	connect time.Duration
	dials   atomic.Int32
}

func (o *hSlowOutbound) Tag() string            { return o.tag }
func (o *hSlowOutbound) Type() string           { return o.typ }
func (o *hSlowOutbound) Status() adapter.Status { return adapter.StatusReady }
func (o *hSlowOutbound) Dependencies() []string { return nil }

func (o *hSlowOutbound) DialContext(ctx context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	o.dials.Add(1)
	select {
	case <-time.After(o.connect):
		client, server := net.Pipe()
		server.Close()
		return client, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func hDetourGroup(t *testing.T, outbounds map[string]adapter.Outbound, detours ...string) (*GroupTransport, []*hGroupMember) {
	manager := hOutboundManager{outbounds: outbounds}
	var members []*hGroupMember
	var tags []string
	for index, detour := range detours {
		member := hMember(string(rune('a'+index)), nil)
		member.detour = detour
		detourDialer, err := dialer.NewDetour(manager, option.OutboundReference{Tag: detour}, true)
		require.NoError(t, err)
		member.exchange = func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
			conn, err := detourDialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:53"))
			if err != nil {
				return nil, err
			}
			conn.Close()
			return hReply("5.5.5.5")(ctx, message)
		}
		members = append(members, member)
		tags = append(tags, member.tag)
	}
	ctx := service.ContextWith[adapter.OutboundManager](hGroupContext(members...), manager)
	group, err := NewGroup(ctx, log.NewNOPFactory().Logger(), "group", option.GroupDNSServerOptions{Mode: C.DNSGroupModeSequential, Servers: tags})
	require.NoError(t, err)
	return group.(*GroupTransport), members
}

// While the proxy the servers are behind is still connecting, no other server behind it is asked:
// each would be one more handshake with the proxy's server (hiddify-app #3041).
func TestH_GroupSequentialWaitsForTheDetour(t *testing.T) {
	proxy := &hSlowOutbound{tag: "proxy", typ: C.TypeVLESS, connect: 1200 * time.Millisecond}
	group, _ := hDetourGroup(t, map[string]adapter.Outbound{"proxy": proxy}, "proxy", "proxy", "proxy")
	_, _, err := hTimedExchange(group, 5*time.Second)
	require.NoError(t, err)
	require.EqualValues(t, 1, proxy.dials.Load())
}

// A proxy that never connects holds the next server back only for the first one's share.
func TestH_GroupSequentialDeadDetourIsTriedAgain(t *testing.T) {
	proxy := &hSlowOutbound{tag: "proxy", typ: C.TypeVLESS, connect: time.Hour}
	group, _ := hDetourGroup(t, map[string]adapter.Outbound{"proxy": proxy}, "proxy", "proxy", "proxy")
	_, took, err := hTimedExchange(group, 5*time.Second)
	require.Error(t, err)
	require.Less(t, took, 5500*time.Millisecond)
	require.GreaterOrEqual(t, proxy.dials.Load(), int32(2))
}

// A server behind another outbound, or behind a direct one, is asked after the usual wait.
func TestH_GroupSequentialOtherDetourIsAsked(t *testing.T) {
	slow := &hSlowOutbound{tag: "slow", typ: C.TypeVLESS, connect: time.Hour}
	fast := &hSlowOutbound{tag: "fast", typ: C.TypeVLESS}
	group, _ := hDetourGroup(t, map[string]adapter.Outbound{"slow": slow, "fast": fast}, "slow", "fast")
	_, took, err := hTimedExchange(group, 5*time.Second)
	require.NoError(t, err)
	require.Less(t, took, time.Second)

	direct := &hSlowOutbound{tag: "direct", typ: C.TypeDirect, connect: time.Hour}
	group, members := hDetourGroup(t, map[string]adapter.Outbound{"direct": direct}, "direct", "direct")
	members[1].exchange = hReply("5.5.5.5")
	_, took, err = hTimedExchange(group, 5*time.Second)
	require.NoError(t, err)
	require.Less(t, took, time.Second)
}

// The server has the whole wait once the proxy has connected, however long that took.
func TestH_GroupSequentialWaitStartsOnceConnected(t *testing.T) {
	proxy := &hSlowOutbound{tag: "proxy", typ: C.TypeVLESS, connect: 400 * time.Millisecond}
	group, members := hDetourGroup(t, map[string]adapter.Outbound{"proxy": proxy}, "proxy", "proxy")
	exchange := members[0].exchange
	members[0].exchange = func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		_, err := exchange(ctx, message)
		if err != nil {
			return nil, err
		}
		return hDelayed(300*time.Millisecond, hReply("5.5.5.5"))(ctx, message)
	}
	_, _, err := hTimedExchange(group, 5*time.Second)
	require.NoError(t, err)
	require.EqualValues(t, 1, proxy.dials.Load())

	// one that stays silent after that is not waited for longer
	group, members = hDetourGroup(t, map[string]adapter.Outbound{"proxy": proxy}, "proxy", "proxy")
	exchange = members[0].exchange
	members[0].exchange = func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		exchange(ctx, message)
		return hHang(ctx, message)
	}
	_, took, err := hTimedExchange(group, 5*time.Second)
	require.NoError(t, err)
	require.InDelta(t, 1300, took.Milliseconds(), 200)
}

// A DNS tunnel gives a connection at once and carries a few bytes a query: its servers are asked
// spread over the time of the lookup, not half a second apart, and the one asked first is not cut
// off after its share. Each lookup used to open a connection to every server, five of them with a
// TLS hello, which filled the tunnel, and none was ever answered (hiddify-app#3136).
func TestH_GroupSequentialThroughADNSTunnel(t *testing.T) {
	t.Parallel()
	for _, outboundType := range []string{C.TypeSoar, C.TypeDNSTT, C.TypeMasterDNS} {
		t.Run(outboundType, func(t *testing.T) {
			t.Parallel()
			tunnel := &hSlowOutbound{tag: "tunnel", typ: outboundType}
			selected := &hGroupOutbound{tag: "select", selected: tunnel}
			group, members := hDetourGroup(t, map[string]adapter.Outbound{"select": selected, "tunnel": tunnel}, "select", "select", "select", "select")
			for _, member := range members {
				connect := member.exchange
				member.exchange = func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
					connect(ctx, message)
					return hDelayed(2500*time.Millisecond, hReply("5.5.5.5"))(ctx, message)
				}
			}
			response, took, err := hTimedExchange(group, 6*time.Second)
			require.NoError(t, err)
			require.Equal(t, []string{"5.5.5.5"}, hAnswerIPs(response))
			require.InDelta(t, 2500, took.Milliseconds(), 300, "the first server asked was cut off")
			require.EqualValues(t, 2, tunnel.dials.Load(), "connections of one lookup")
		})
	}
}

// Through any other proxy the next server is still asked after half a second.
func TestH_GroupSequentialThroughAProxyThatConnectsAtOnce(t *testing.T) {
	t.Parallel()
	proxy := &hSlowOutbound{tag: "proxy", typ: C.TypeTUIC}
	group, members := hDetourGroup(t, map[string]adapter.Outbound{"proxy": proxy}, "proxy", "proxy")
	connect := members[0].exchange
	members[0].exchange = func(ctx context.Context, message *mDNS.Msg) (*mDNS.Msg, error) {
		connect(ctx, message)
		return hHang(ctx, message)
	}
	_, took, err := hTimedExchange(group, 6*time.Second)
	require.NoError(t, err)
	require.InDelta(t, 500, took.Milliseconds(), 200)
}

// A server that cannot be reached through the tunnel, as behind a SOCKS proxy at its other end, holds
// the next one back only for its share.
func TestH_GroupSequentialDeadServerBehindADNSTunnel(t *testing.T) {
	t.Parallel()
	tunnel := &hSlowOutbound{tag: "tunnel", typ: C.TypeDNSTT, connect: time.Hour}
	group, members := hDetourGroup(t, map[string]adapter.Outbound{"tunnel": tunnel}, "tunnel", "tunnel")
	members[1].exchange = hReply("5.5.5.5")
	_, took, err := hTimedExchange(group, 5*time.Second)
	require.NoError(t, err)
	require.InDelta(t, 2500, took.Milliseconds(), 300)
}
